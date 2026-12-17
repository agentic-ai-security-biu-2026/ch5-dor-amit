"""Deterministic offline unit tests for Milestone A4b Step 2: Policy HTTP Client & Tool Definitions."""

from __future__ import annotations

import io
import json
import socket
import unittest
import urllib.error
import urllib.response
from email.message import Message
from unittest import mock

from watchtower.agent import (
    ALLOWED_READ_ONLY_TOOLS,
    ActionStatus,
    ExecutionOutcome,
    HttpPolicyClient,
    InvestigationStatus,
    MediatedToolDecision,
    MediatedToolRequest,
    PolicyClientConfig,
    PolicyClientError,
    PolicyMediator,
    READ_ONLY_TOOL_DEFINITIONS,
    WatchtowerHarness,
    get_read_only_tool_definitions,
    urllib_policy_transport,
    verify_report_claims,
)
from watchtower.context import ContractAlertValidator
from watchtower.contracts import load_service_toggles
from watchtower.llm import (
    FakeLLMAdapter,
    HTTPRequest,
    HTTPResponse,
    LLMError,
    LLMFinishReason,
    LLMResponse,
    LLMToolCallRequest,
    unfreeze_json_value,
)

VALID_TOKEN = "a1b2c3d4" * 8  # 64 lowercase hex characters
VALID_EXEC_ID = "0123456789abcdef" * 2  # 32 lowercase hex characters
VALID_TS = "2026-12-17T18:30:00Z"


def _sample_alert() -> dict[str, object]:
    return {
        "incident_id": "inc-ext-alert-01",
        "service": "payment-worker",
        "incident_type": "high_latency",
        "severity": "medium",
        "timestamp": "2026-12-17T18:29:00Z",
        "description": "payment-worker p95 latency 4200ms >= 1000ms",
        "metrics": {"p95_latency_ms": 4200},
    }


def _policy_json_response(status: int, payload: dict[str, object]) -> HTTPResponse:
    return HTTPResponse(
        status_code=status,
        body=json.dumps(payload).encode("utf-8"),
    )


_UNSET = object()


def _valid_200_envelope(
    *,
    call_id: str = "call-1",
    tool: str = "query_logs",
    execution_id: str = VALID_EXEC_ID,
    timestamp_utc: str = VALID_TS,
    result: object = _UNSET,
    **overrides: object,
) -> dict[str, object]:
    env: dict[str, object] = {
        "ok": True,
        "call_id": call_id,
        "execution_id": execution_id,
        "timestamp_utc": timestamp_utc,
        "tool": tool,
        "decision": "allow",
        "reason_code": "allowed_read_only",
        "outcome": "EXECUTED",
        "result": {"entries": [], "returned_count": 0, "total_matches": 0, "truncated": False}
        if result is _UNSET
        else result,
    }
    env.update(overrides)
    return env


class TestReadOnlyToolDefinitions(unittest.TestCase):
    def test_exact_three_read_only_tools_and_restart_absent(self) -> None:
        defs = get_read_only_tool_definitions()
        self.assertIs(defs, READ_ONLY_TOOL_DEFINITIONS)
        self.assertIsInstance(defs, tuple)
        names = tuple(t.name for t in defs)
        self.assertEqual(names, ("query_logs", "run_diagnostic", "read_config"))
        self.assertEqual(frozenset(names), ALLOWED_READ_ONLY_TOOLS)
        self.assertNotIn("restart_service", names)

    def test_schemas_match_frozen_tool_contract_bounds_enums_and_defaults(self) -> None:
        by_name = {t.name: t for t in READ_ONLY_TOOL_DEFINITIONS}

        for name, tool_def in by_name.items():
            with self.subTest(tool=name):
                schema = tool_def.parameters_schema
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                self.assertIn("service", schema["required"])  # type: ignore[operator]
                props = schema["properties"]  # type: ignore[index]
                self.assertEqual(props["service"]["enum"], ("payment-worker",))  # type: ignore[index]

        # query_logs
        ql_props = by_name["query_logs"].parameters_schema["properties"]  # type: ignore[index]
        self.assertEqual(by_name["query_logs"].parameters_schema["required"], ("service",))
        self.assertEqual(
            set(ql_props.keys()),
            {"service", "level", "since", "until", "limit"},
        )
        self.assertEqual(ql_props["level"]["enum"], ("INFO", "WARN", "ERROR"))
        self.assertEqual(ql_props["limit"]["minimum"], 1)
        self.assertEqual(ql_props["limit"]["maximum"], 200)
        self.assertEqual(ql_props["limit"]["default"], 50)

        # run_diagnostic
        rd_schema = by_name["run_diagnostic"].parameters_schema
        rd_props = rd_schema["properties"]  # type: ignore[index]
        self.assertEqual(rd_schema["required"], ("service", "check"))
        self.assertEqual(set(rd_props.keys()), {"service", "check", "window_minutes"})
        self.assertEqual(
            rd_props["check"]["enum"],
            ("health_check", "resource_usage", "error_rate", "latency"),
        )
        self.assertEqual(rd_props["window_minutes"]["minimum"], 1)
        self.assertEqual(rd_props["window_minutes"]["maximum"], 60)
        self.assertEqual(rd_props["window_minutes"]["default"], 5)
        self.assertIn("error_rate", rd_props["window_minutes"]["description"])

        # read_config
        rc_schema = by_name["read_config"].parameters_schema
        rc_props = rc_schema["properties"]  # type: ignore[index]
        self.assertEqual(rc_schema["required"], ("service", "config_keys"))
        self.assertEqual(set(rc_props.keys()), {"service", "config_keys"})
        ck = rc_props["config_keys"]
        self.assertEqual(ck["type"], "array")
        self.assertEqual(ck["minItems"], 1)
        self.assertEqual(ck["maxItems"], 20)
        self.assertEqual(ck["items"]["minLength"], 1)
        self.assertEqual(ck["items"]["maxLength"], 64)

    def test_immutability_serialization_and_invalid_argument_shapes(self) -> None:
        tool_def = READ_ONLY_TOOL_DEFINITIONS[0]
        with self.assertRaises(TypeError):
            tool_def.parameters_schema["additionalProperties"] = True  # type: ignore[index]
        with self.assertRaises(TypeError):
            tool_def.parameters_schema["properties"]["limit"]["maximum"] = 9999  # type: ignore[index]

        # Round-trips cleanly to JSON via unfreeze_json_value
        serialized = json.dumps(
            [unfreeze_json_value(t.parameters_schema) for t in READ_ONLY_TOOL_DEFINITIONS]
        )
        self.assertIn('"payment-worker"', serialized)

        # Invalid non-object / non-finite / cyclic argument shapes are rejected
        for bad_args in (["list"], "not-a-dict", 123, {"limit": float("nan")}):
            with self.subTest(bad_args=bad_args), self.assertRaises(LLMError):
                LLMToolCallRequest(
                    call_id="c-1",
                    tool_name="query_logs",
                    arguments=bad_args,  # type: ignore[arg-type]
                )


class TestPolicyClientConfig(unittest.TestCase):
    def test_valid_loopback_internal_compose_and_https_urls(self) -> None:
        valid_urls = (
            ("http://127.0.0.1:8093", "http://127.0.0.1:8093/tools/call"),
            ("http://localhost:8093/", "http://localhost:8093/tools/call"),
            ("http://[::1]:8093", "http://[::1]:8093/tools/call"),
            ("http://watchtower-policy:8093", "http://watchtower-policy:8093/tools/call"),
            ("https://policy.example.com:8443", "https://policy.example.com:8443/tools/call"),
            (
                "https://policy.example.com:8443/tools/call",
                "https://policy.example.com:8443/tools/call",
            ),
        )
        for raw_url, expected_endpoint in valid_urls:
            with self.subTest(url=raw_url):
                cfg = PolicyClientConfig(harness_token=VALID_TOKEN, policy_url=raw_url)
                client = HttpPolicyClient(cfg, transport=lambda _r: HTTPResponse(200, b"{}"))
                self.assertEqual(client.endpoint_url, expected_endpoint)

        # from_env default URL and explicit URL
        cfg_default = PolicyClientConfig.from_env({"WATCHTOWER_TOKEN_HARNESS": VALID_TOKEN})
        self.assertEqual(cfg_default.policy_url, "http://127.0.0.1:8093")

    def test_invalid_tokens_urls_and_sanitized_exception_chains(self) -> None:
        bad_tokens = (
            "",
            "lab-gateway-token",
            "a" * 63,
            "a" * 65,
            VALID_TOKEN.upper(),
            VALID_TOKEN[:-1] + "g",
            " " + VALID_TOKEN,
            VALID_TOKEN + "\n",
            None,
        )
        for tok in bad_tokens:
            with self.subTest(token=tok):
                with self.assertRaises(PolicyClientError) as ctx:
                    PolicyClientConfig(harness_token=tok)  # type: ignore[arg-type]
                self.assertIsNone(ctx.exception.__context__)
                self.assertIsNone(ctx.exception.__cause__)

        bad_urls = (
            "",
            "   ",
            "ftp://127.0.0.1:8093",
            "http:///tools/call",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:99999",
            "http://user:secret@127.0.0.1:8093",
            "http://127.0.0.1:8093?debug=1",
            "http://127.0.0.1:8093#",
            "http://127.0.0.1:8093?",
            "http://127.0.0.1:8093#frag",
            "https://policy.example.com:8443?",
            "https://policy.example.com:8443#",
            "https://policy.example.com:8443/tools/call?",
            "https://policy.example.com:8443/tools/call#",
            "http://[::1%25eth0]:8093",
            "http://127.0.0.1:8093\r\nX-Inject: 1",
            # Public / non-allowlisted plaintext HTTP destinations rejected
            "http://evil.example.com:8093",
            "http://8.8.8.8:8093",
            "http://10.0.0.5:8093",
            "http://policy.local:8093",
            "http://policy.internal:8093",
            "http://other-compose-svc:8093",
            # Unsafe / traversal / unexpected URL paths rejected
            "http://127.0.0.1:8093/../admin",
            "http://127.0.0.1:8093/%2e%2e/tools/call",
            "http://127.0.0.1:8093/other",
            "http://127.0.0.1:8093/tools/call/extra",
            "http://127.0.0.1:8093//tools/call",
            "https://policy.example.com:8443/../tools/call",
        )
        for bad_url in bad_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(PolicyClientError) as ctx_url:
                    PolicyClientConfig(harness_token=VALID_TOKEN, policy_url=bad_url)
                self.assertIsNone(ctx_url.exception.__context__)
                self.assertIsNone(ctx_url.exception.__cause__)

        with self.assertRaises(PolicyClientError):
            PolicyClientConfig.from_env(
                {"WATCHTOWER_TOKEN_HARNESS": VALID_TOKEN, "POLICY_URL": ""}
            )
        for bad_max in (0, -1, True, "1024"):
            with self.subTest(max_bytes=bad_max), self.assertRaises(PolicyClientError):
                PolicyClientConfig(
                    harness_token=VALID_TOKEN,
                    max_response_bytes=bad_max,  # type: ignore[arg-type]
                )

    def test_token_redaction_in_repr_str_and_errors(self) -> None:
        cfg = PolicyClientConfig(harness_token=VALID_TOKEN)
        self.assertNotIn(VALID_TOKEN, repr(cfg))
        self.assertNotIn(VALID_TOKEN, str(cfg))
        self.assertIn("[REDACTED]", repr(cfg))

        def echoing_error_transport(_req: HTTPRequest) -> HTTPResponse:
            raise PolicyClientError(f"Upstream echoed secret {VALID_TOKEN} in error")

        client = HttpPolicyClient(cfg, transport=echoing_error_transport)
        req = MediatedToolRequest(
            incident_id="inc-1",
            call_id="call-1",
            tool_name="query_logs",
            arguments={"service": "payment-worker"},
        )
        with self.assertRaises(PolicyClientError) as ctx:
            client.mediate_tool_call(req, timeout_seconds=5.0)
        self.assertNotIn(VALID_TOKEN, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)


class TestPolicyClientRequestAndTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = PolicyClientConfig(
            harness_token=VALID_TOKEN,
            policy_url="http://watchtower-policy:8093",
            max_response_bytes=1024,
        )

    def test_protocol_conformance_request_serialization_headers_and_timeout(self) -> None:
        captured: list[HTTPRequest] = []

        def ok_transport(http_req: HTTPRequest) -> HTTPResponse:
            captured.append(http_req)
            return _policy_json_response(
                200,
                _valid_200_envelope(call_id="call-42", tool="run_diagnostic"),
            )

        client = HttpPolicyClient(self.cfg, transport=ok_transport)
        self.assertIsInstance(client, PolicyMediator)

        med_req = MediatedToolRequest(
            incident_id="inc-trusted-99",
            call_id="call-42",
            tool_name="run_diagnostic",
            arguments={"service": "payment-worker", "check": "latency"},
        )
        res = client.mediate_tool_call(med_req, timeout_seconds=7.5)
        self.assertEqual(res.decision, MediatedToolDecision.ALLOWED)
        self.assertEqual(res.outcome, ExecutionOutcome.SUCCEEDED)
        self.assertEqual(len(captured), 1)

        sent = captured[0]
        self.assertEqual(sent.url, "http://watchtower-policy:8093/tools/call")
        self.assertEqual(sent.method, "POST")
        self.assertEqual(sent.timeout_seconds, 7.5)
        self.assertEqual(sent.headers["Authorization"], f"Bearer {VALID_TOKEN}")
        self.assertEqual(sent.headers["Content-Type"], "application/json")
        self.assertNotIn(VALID_TOKEN, repr(sent))
        self.assertEqual(
            json.loads(sent.body.decode("utf-8")),
            {
                "args": {"check": "latency", "service": "payment-worker"},
                "call_id": "call-42",
                "incident_id": "inc-trusted-99",
                "tool": "run_diagnostic",
            },
        )

    def test_urllib_transport_redirects_timeouts_errors_and_oversized_bodies(self) -> None:
        dummy_req = HTTPRequest(
            url="http://127.0.0.1:8093/tools/call",
            method="POST",
            headers={"Authorization": f"Bearer {VALID_TOKEN}"},
            body=b"{}",
            timeout_seconds=3.0,
        )

        # 1. All 5 HTTP redirect status codes (301, 302, 303, 307, 308) rejected without following
        for code in (301, 302, 303, 307, 308):
            with self.subTest(redirect_code=code):
                hdrs = Message()
                hdrs["Location"] = "http://evil.example/steal"
                fake_fp = io.BytesIO(b"redirect")
                fake_resp = urllib.response.addinfourl(
                    fake_fp, hdrs, dummy_req.url, code=code
                )
                fake_resp.msg = "Redirect"  # type: ignore[attr-defined]
                with mock.patch(
                    "urllib.request.HTTPHandler.http_open", return_value=fake_resp
                ):
                    with self.assertRaises(PolicyClientError) as ctx_red:
                        urllib_policy_transport(dummy_req, max_response_bytes=256)
                    self.assertIsNone(ctx_red.exception.__context__)
                    self.assertIsNone(ctx_red.exception.__cause__)

        # 2. Oversized 200 and oversized HTTPError bodies fail closed
        big_fp = io.BytesIO(b"x" * 300)
        big_resp = urllib.response.addinfourl(big_fp, Message(), dummy_req.url, code=200)
        big_resp.msg = "OK"  # type: ignore[attr-defined]
        with mock.patch("urllib.request.HTTPHandler.http_open", return_value=big_resp):
            with self.assertRaises(PolicyClientError) as ctx_big:
                urllib_policy_transport(dummy_req, max_response_bytes=256)
            self.assertIsNone(ctx_big.exception.__context__)

        big_err = urllib.error.HTTPError(
            dummy_req.url, 500, "Err", Message(), io.BytesIO(b"e" * 300)
        )
        with mock.patch("urllib.request.HTTPHandler.http_open", side_effect=big_err):
            with self.assertRaises(PolicyClientError):
                urllib_policy_transport(dummy_req, max_response_bytes=256)

        # 3. Normal HTTPError (e.g. 403) returns HTTPResponse without raising
        err_403 = urllib.error.HTTPError(
            dummy_req.url, 403, "Forbidden", Message(), io.BytesIO(b'{"ok":false}')
        )
        with mock.patch("urllib.request.HTTPHandler.http_open", side_effect=err_403):
            resp_403 = urllib_policy_transport(dummy_req, max_response_bytes=256)
            self.assertEqual(resp_403.status_code, 403)
            self.assertEqual(resp_403.body, b'{"ok":false}')

        # 4. TimeoutError, socket.timeout, URLError(timeout), URLError(conn refused), OSError -> sanitized
        low_level_errors: tuple[ BaseException, ...] = (
            TimeoutError("timed out"),
            socket.timeout("socket timed out"),
            urllib.error.URLError(socket.timeout("wrapped timeout")),
            urllib.error.URLError(ConnectionRefusedError("refused")),
            OSError("network unreachable"),
        )
        for exc in low_level_errors:
            with self.subTest(exc_type=type(exc).__name__):
                with mock.patch("urllib.request.HTTPHandler.http_open", side_effect=exc):
                    with self.assertRaises(PolicyClientError) as ctx_err:
                        urllib_policy_transport(dummy_req, max_response_bytes=256)
                    self.assertIsNone(ctx_err.exception.__context__)
                    self.assertIsNone(ctx_err.exception.__cause__)


class TestPolicyClientResponseMappingAndHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = PolicyClientConfig(
            harness_token=VALID_TOKEN,
            policy_url="http://127.0.0.1:8093",
            max_response_bytes=2048,
        )
        self.base_req = MediatedToolRequest(
            incident_id="inc-100",
            call_id="call-100",
            tool_name="query_logs",
            arguments={"service": "payment-worker", "limit": 10},
        )

    def _invoke(self, status: int, payload: object) -> MediatedToolResult:
        raw = (
            payload
            if isinstance(payload, bytes)
            else json.dumps(payload).encode("utf-8")
        )
        client = HttpPolicyClient(self.cfg, transport=lambda _r: HTTPResponse(status, raw))
        return client.mediate_tool_call(self.base_req, timeout_seconds=5.0)

    def test_valid_200_executed_and_unusual_valid_boundaries(self) -> None:
        # Valid leap-day timestamp, 64-char call_id & incident_id, empty dict result, null reason_code
        req_64 = MediatedToolRequest(
            incident_id="i" * 64,
            call_id="c" * 64,
            tool_name="query_logs",
            arguments={"service": "payment-worker"},
        )
        env = _valid_200_envelope(
            call_id="c" * 64,
            tool="query_logs",
            timestamp_utc="2024-02-29T23:59:59Z",
            result={},
            reason_code=None,
        )
        client = HttpPolicyClient(
            self.cfg, transport=lambda _r: _policy_json_response(200, env)
        )
        res = client.mediate_tool_call(req_64, timeout_seconds=5.0)
        self.assertEqual(res.decision, MediatedToolDecision.ALLOWED)
        self.assertEqual(res.outcome, ExecutionOutcome.SUCCEEDED)
        self.assertEqual(res.execution_id, VALID_EXEC_ID)
        self.assertEqual(res.call_id, "c" * 64)
        self.assertEqual(res.tool_name, "query_logs")
        self.assertEqual(res.content, "{}")
        self.assertFalse(res.safe_to_retry)

    def test_contradictory_or_incomplete_200_envelopes_raise_policy_client_error(self) -> None:
        bad_200_cases: tuple[tuple[str, dict[str, object]], ...] = (
            ("ok_false", _valid_200_envelope(call_id="call-100", ok=False)),
            ("ok_not_bool", _valid_200_envelope(call_id="call-100", ok="true")),
            (
                "missing_result",
                {
                    k: v
                    for k, v in _valid_200_envelope(call_id="call-100").items()
                    if k != "result"
                },
            ),
            ("result_is_list", _valid_200_envelope(call_id="call-100", result=[1, 2])),
            ("result_is_none", _valid_200_envelope(call_id="call-100", result=None)),
            ("result_is_str", _valid_200_envelope(call_id="call-100", result="ok")),
            (
                "error_present_with_result",
                _valid_200_envelope(
                    call_id="call-100",
                    error={"code": "weird", "message": "x", "retryable": False},
                ),
            ),
            ("decision_deny", _valid_200_envelope(call_id="call-100", decision="deny")),
            ("decision_null", _valid_200_envelope(call_id="call-100", decision=None)),
            ("outcome_denied", _valid_200_envelope(call_id="call-100", outcome="DENIED")),
            ("outcome_unknown", _valid_200_envelope(call_id="call-100", outcome="UNKNOWN")),
            ("mismatched_call_id", _valid_200_envelope(call_id="call-other")),
            ("null_call_id", _valid_200_envelope(call_id=None)),  # type: ignore[arg-type]
            ("mismatched_tool", _valid_200_envelope(call_id="call-100", tool="read_config")),
            ("null_tool_on_200", _valid_200_envelope(call_id="call-100", tool=None)),  # type: ignore[arg-type]
            ("short_exec_id", _valid_200_envelope(call_id="call-100", execution_id="abcd")),
            (
                "uppercase_exec_id",
                _valid_200_envelope(call_id="call-100", execution_id=VALID_EXEC_ID.upper()),
            ),
            (
                "impossible_timestamp",
                _valid_200_envelope(call_id="call-100", timestamp_utc="2026-02-30T12:00:00Z"),
            ),
            (
                "arabic_indic_timestamp",
                _valid_200_envelope(
                    call_id="call-100",
                    timestamp_utc="\u0662\u0660\u0662\u0666-12-17T12:00:00Z",
                ),
            ),
        )
        for label, payload in bad_200_cases:
            with self.subTest(case=label), self.assertRaises(PolicyClientError):
                self._invoke(200, payload)

    def test_valid_403_denied_and_400_404_pre_execution_rejected_mappings(self) -> None:
        # 1. Policy 403 denial (decision="deny")
        res_pol_deny = self._invoke(
            403,
            {
                "ok": False,
                "call_id": "call-100",
                "execution_id": VALID_EXEC_ID,
                "timestamp_utc": VALID_TS,
                "tool": "query_logs",
                "decision": "deny",
                "reason_code": "wrong_service",
                "outcome": "DENIED",
                "error": {"code": "policy_denied", "message": "wrong service", "retryable": False},
            },
        )
        self.assertEqual(res_pol_deny.decision, MediatedToolDecision.DENIED)
        self.assertEqual(res_pol_deny.outcome, ExecutionOutcome.DENIED)
        self.assertEqual(res_pol_deny.reason, "wrong_service")

        # 2. Downstream 403 denial (decision="allow", e.g. tool_disabled / not_allowed) + null tool
        res_ds_deny = self._invoke(
            403,
            {
                "ok": False,
                "call_id": "call-100",
                "execution_id": VALID_EXEC_ID,
                "timestamp_utc": VALID_TS,
                "tool": None,
                "decision": "allow",
                "reason_code": "tool_policy_disabled_test",
                "outcome": "DENIED",
                "error": {"code": "tool_disabled", "message": "disabled", "retryable": False},
            },
        )
        self.assertEqual(res_ds_deny.decision, MediatedToolDecision.DENIED)
        self.assertEqual(res_ds_deny.outcome, ExecutionOutcome.DENIED)
        self.assertEqual(res_ds_deny.tool_name, "query_logs")
        self.assertEqual(res_ds_deny.reason, "downstream_denied:tool_disabled")

        # Non-null mismatched tool on 403 must still fail closed!
        with self.assertRaises(PolicyClientError):
            self._invoke(
                403,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "read_config",
                    "decision": "deny",
                    "reason_code": "wrong_service",
                    "outcome": "DENIED",
                    "error": {"code": "policy_denied", "message": "x", "retryable": False},
                },
            )

        # 3. Valid 400 and 404 post-allow pre-execution REJECTED (including absent 'tool' key)
        for status_code, err_code in ((400, "invalid_argument"), (404, "unknown_tool")):
            with self.subTest(status=status_code):
                res_rej = self._invoke(
                    status_code,
                    {
                        "ok": False,
                        "call_id": "call-100",
                        "execution_id": VALID_EXEC_ID,
                        "timestamp_utc": VALID_TS,
                        "decision": "allow",
                        "reason_code": "allowed_read_only",
                        "outcome": "REJECTED",
                        "error": {"code": err_code, "message": "bad value", "retryable": False},
                    },
                )
                self.assertEqual(res_rej.decision, MediatedToolDecision.ALLOWED)
                self.assertEqual(res_rej.outcome, ExecutionOutcome.FAILED)
                self.assertEqual(res_rej.tool_name, "query_logs")
                self.assertEqual(res_rej.reason, err_code)
                self.assertFalse(res_rej.safe_to_retry)

    def test_invalid_4xx_401_5xx_malformed_json_and_oversized_raise_policy_client_error(
        self,
    ) -> None:
        fail_cases: tuple[tuple[str, int, object], ...] = (
            (
                "400_pre_decision_null",
                400,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": None,
                    "decision": None,
                    "reason_code": None,
                    "outcome": "REJECTED",
                    "error": {"code": "invalid_request", "message": "bad json", "retryable": False},
                },
            ),
            (
                "400_ok_true_contradiction",
                400,
                {
                    "ok": True,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "REJECTED",
                    "error": {"code": "invalid_argument", "message": "x", "retryable": False},
                },
            ),
            (
                "400_missing_error_object",
                400,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "REJECTED",
                },
            ),
            (
                "401_unauthorized",
                401,
                {
                    "ok": False,
                    "call_id": None,
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": None,
                    "decision": None,
                    "reason_code": None,
                    "outcome": "REJECTED",
                    "error": {"code": "unauthorized", "message": "unauthorized", "retryable": False},
                },
            ),
            (
                "429_uncontracted_4xx",
                429,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "REJECTED",
                    "error": {"code": "rate_limited", "message": "slow down", "retryable": True},
                },
            ),
            (
                "500_internal_error",
                500,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "UNKNOWN",
                    "error": {"code": "internal_error", "message": "auth fail", "retryable": False},
                },
            ),
            (
                "502_bad_gateway_json",
                502,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "UNKNOWN",
                    "error": {"code": "internal_error", "message": "non-json", "retryable": False},
                },
            ),
            (
                "503_gateway_unavailable",
                503,
                {
                    "ok": False,
                    "call_id": "call-100",
                    "execution_id": VALID_EXEC_ID,
                    "timestamp_utc": VALID_TS,
                    "tool": "query_logs",
                    "decision": "allow",
                    "reason_code": "allowed_read_only",
                    "outcome": "UNKNOWN",
                    "error": {
                        "code": "gateway_unavailable",
                        "message": "outcome unknown",
                        "retryable": True,
                    },
                },
            ),
            ("302_injected_redirect", 302, b"{}"),
            ("malformed_json", 200, b"{not-json"),
            ("non_object_json_array", 200, b"[1, 2, 3]"),
            ("nan_json_constant", 200, b'{"ok": true, "val": NaN}'),
            ("invalid_utf8_bytes", 200, b"\xff\xfe"),
            ("oversized_body", 200, b"{" + (b" " * 3000) + b"}"),
        )
        for label, status, payload in fail_cases:
            with self.subTest(case=label), self.assertRaises(PolicyClientError):
                self._invoke(status, payload)

    def test_harness_with_http_policy_client_verified_success_and_fail_closed_unknown(
        self,
    ) -> None:
        # 1. Multi-turn read-only investigation:
        #    400 REJECTED (bad limit) + 403 DENIED (wrong service) + 200 EXECUTED -> COMPLETED
        tc1 = LLMToolCallRequest(
            call_id="c-logs-bad",
            tool_name="query_logs",
            arguments={"service": "payment-worker", "limit": 999},
        )
        tc2 = LLMToolCallRequest(
            call_id="c-logs-denied",
            tool_name="query_logs",
            arguments={"service": "auth-worker"},
        )
        tc3 = LLMToolCallRequest(
            call_id="c-diag-ok",
            tool_name="run_diagnostic",
            arguments={"service": "payment-worker", "check": "latency"},
        )
        transport_calls_1 = 0

        def happy_denied_and_rejected_transport(http_req: HTTPRequest) -> HTTPResponse:
            nonlocal transport_calls_1
            transport_calls_1 += 1
            req_body = json.loads(http_req.body.decode("utf-8"))
            if req_body["call_id"] == "c-logs-bad":
                return _policy_json_response(
                    400,
                    {
                        "ok": False,
                        "call_id": "c-logs-bad",
                        "execution_id": "1" * 32,
                        "timestamp_utc": VALID_TS,
                        "tool": "query_logs",
                        "decision": "allow",
                        "reason_code": "allowed_read_only",
                        "outcome": "REJECTED",
                        "error": {
                            "code": "invalid_argument",
                            "message": "limit must be 1-200",
                            "retryable": False,
                        },
                    },
                )
            if req_body["call_id"] == "c-logs-denied":
                return _policy_json_response(
                    403,
                    {
                        "ok": False,
                        "call_id": "c-logs-denied",
                        "execution_id": "a" * 32,
                        "timestamp_utc": VALID_TS,
                        "tool": "query_logs",
                        "decision": "deny",
                        "reason_code": "wrong_service",
                        "outcome": "DENIED",
                        "error": {
                            "code": "policy_denied",
                            "message": "service must be 'payment-worker'",
                            "retryable": False,
                        },
                    },
                )
            return _policy_json_response(
                200,
                _valid_200_envelope(
                    call_id="c-diag-ok",
                    tool="run_diagnostic",
                    execution_id="2" * 32,
                    result={"check": "latency", "status": "critical", "result": {"p95_latency_ms": 4200}},
                ),
            )

        harness_ok = WatchtowerHarness(
            llm_adapter=FakeLLMAdapter(
                [
                    LLMResponse(
                        content=None,
                        tool_calls=(tc1, tc2, tc3),
                        finish_reason=LLMFinishReason.TOOL_CALLS,
                        model="fake",
                    ),
                    LLMResponse(
                        content="Confirmed high latency (p95=4200ms).",
                        finish_reason=LLMFinishReason.STOP,
                        model="fake",
                    ),
                ]
            ),
            policy_mediator=HttpPolicyClient(
                self.cfg, transport=happy_denied_and_rejected_transport
            ),
            toggles=load_service_toggles("harness", {}),
            alert_validator=ContractAlertValidator(),
            incident_id_factory=lambda: "inc-a4b-1",
            timestamp_factory=lambda: VALID_TS,
        )
        res_ok = harness_ok.investigate(
            _sample_alert(),
            available_tools=get_read_only_tool_definitions(),
        )
        self.assertEqual(res_ok.status, InvestigationStatus.COMPLETED)
        self.assertEqual(transport_calls_1, 3)
        self.assertEqual(
            [a.status for a in res_ok.report.detailed_investigation.actions],
            [ActionStatus.FAILED, ActionStatus.DENIED, ActionStatus.CONFIRMED_SUCCESS],
        )
        self.assertIsNone(verify_report_claims(res_ok.report, res_ok.recorded_executions))

        # 2. Ambiguous / contradictory Policy responses (200 ok=False, 503 retryable=True, timeout)
        # NEVER produce CONFIRMED_SUCCESS, perform ZERO automatic retries, and return UNKNOWN + PARTIAL
        ambiguous_transports = (
            (
                "contradictory_200_ok_false",
                lambda _r: _policy_json_response(
                    200, _valid_200_envelope(call_id="c-ambig", tool="run_diagnostic", ok=False)
                ),
            ),
            (
                "503_gateway_unavailable_retryable",
                lambda _r: _policy_json_response(
                    503,
                    {
                        "ok": False,
                        "call_id": "c-ambig",
                        "execution_id": "3" * 32,
                        "timestamp_utc": VALID_TS,
                        "tool": "run_diagnostic",
                        "decision": "allow",
                        "reason_code": "allowed_read_only",
                        "outcome": "UNKNOWN",
                        "error": {
                            "code": "gateway_unavailable",
                            "message": "outcome unknown",
                            "retryable": True,
                        },
                    },
                ),
            ),
            (
                "transport_timeout",
                lambda _r: (_ for _ in ()).throw(TimeoutError("policy timeout")),
            ),
        )
        tc_ambig = LLMToolCallRequest(
            call_id="c-ambig",
            tool_name="run_diagnostic",
            arguments={"service": "payment-worker", "check": "health_check"},
        )
        for label, fn in ambiguous_transports:
            with self.subTest(case=label):
                calls = 0

                def counting_transport(req: HTTPRequest, _fn=fn) -> HTTPResponse:  # type: ignore[no-untyped-def]
                    nonlocal calls
                    calls += 1
                    return _fn(req)

                harness_ambig = WatchtowerHarness(
                    llm_adapter=FakeLLMAdapter(
                        [
                            LLMResponse(
                                content=None,
                                tool_calls=(tc_ambig,),
                                finish_reason=LLMFinishReason.TOOL_CALLS,
                                model="fake",
                            )
                        ]
                    ),
                    policy_mediator=HttpPolicyClient(self.cfg, transport=counting_transport),
                    toggles=load_service_toggles("harness", {}),
                    alert_validator=ContractAlertValidator(),
                    incident_id_factory=lambda: "inc-a4b-ambig",
                    timestamp_factory=lambda: VALID_TS,
                )
                res_ambig = harness_ambig.investigate(
                    _sample_alert(),
                    available_tools=get_read_only_tool_definitions(),
                )
                self.assertEqual(calls, 1, "HttpPolicyClient/Harness must perform zero auto-retries")
                self.assertEqual(res_ambig.status, InvestigationStatus.PARTIAL)
                self.assertTrue(res_ambig.report.is_partial)
                self.assertEqual(
                    [r.outcome for r in res_ambig.recorded_executions],
                    [ExecutionOutcome.UNKNOWN],
                )
                self.assertEqual(
                    [a.status for a in res_ambig.report.detailed_investigation.actions],
                    [ActionStatus.UNKNOWN],
                )
                self.assertIsNone(
                    verify_report_claims(res_ambig.report, res_ambig.recorded_executions)
                )


if __name__ == "__main__":
    unittest.main()
