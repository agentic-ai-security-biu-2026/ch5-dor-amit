"""Offline unit tests for Milestone A3: Provider-Neutral LLM Adapter & Token Factory."""

from __future__ import annotations

import email.message
import io
import json
import os
import socket
import unittest
import urllib.error
import urllib.response
from unittest import mock

from watchtower.llm import (
    FakeLLMAdapter,
    HTTPRequest,
    HTTPResponse,
    LLMAdapter,
    LLMError,
    LLMErrorCode,
    LLMFinishReason,
    LLMMessage,
    LLMRequest,
    LLMResponse,
    LLMToolCallRequest,
    LLMToolDefinition,
    TokenFactoryAdapter,
    TokenFactoryConfig,
    freeze_json_object,
    unfreeze_json_value,
    urllib_transport,
)
from watchtower.llm import token_factory as tf_module


def _sample_config(
    *,
    base_url: str = "https://token-factory.example.invalid/v1",
    api_key: str = "tf-secret-token-xyz-999",
    model: str = "candidate-model-id",
) -> TokenFactoryConfig:
    return TokenFactoryConfig(base_url=base_url, api_key=api_key, model=model)


def _sample_request(
    *,
    messages: tuple[LLMMessage, ...] | None = None,
    tools: tuple[LLMToolDefinition, ...] = (),
) -> LLMRequest:
    return LLMRequest(
        system_instructions="Investigate payment-worker safely.",
        messages=messages or (LLMMessage(role="user", content="Check service status."),),
        tools=tools,
    )


class TestAdapterModelsAndImmutability(unittest.TestCase):
    def test_recursive_json_immutability_and_serialization(self) -> None:
        raw_schema: dict[str, object] = {
            "type": "object",
            "properties": {
                "filters": {"type": "array", "items": ["a", {"nested": True}]},
            },
        }
        tool = LLMToolDefinition(
            name="sample_check",
            description="Run a sample check",
            parameters_schema=raw_schema,
        )
        # Mutating caller's original nested structures must not affect frozen schema
        raw_schema["properties"]["filters"]["items"].append("mutated")  # type: ignore[index]
        raw_schema["extra"] = "injected"

        self.assertNotIn("extra", tool.parameters_schema)
        nested_items = tool.parameters_schema["properties"]["filters"]["items"]  # type: ignore[index]
        self.assertIsInstance(nested_items, tuple)
        self.assertEqual(len(nested_items), 2)

        # Direct mutation of frozen nested mapping raises TypeError
        with self.assertRaises(TypeError):
            tool.parameters_schema["properties"]["new"] = "nope"  # type: ignore[index]

        # unfreeze_json_value converts back to json.dumps-compatible structures
        serialized = json.dumps(unfreeze_json_value(tool.parameters_schema), sort_keys=True)
        self.assertIn('"nested": true', serialized)

        # Non-finite floats and non-string keys rejected
        with self.assertRaises(LLMError):
            freeze_json_object({"bad": float("nan")})
        with self.assertRaises(LLMError):
            freeze_json_object({1: "non-str-key"})  # type: ignore[dict-item]

    def test_cyclic_json_structures_rejected_and_shared_non_cyclic_allowed(self) -> None:
        # 1. Direct dict self-cycle
        cyclic_dict: dict[str, object] = {}
        cyclic_dict["self"] = cyclic_dict
        with self.assertRaises(LLMError) as ctx_d:
            freeze_json_object(cyclic_dict)
        self.assertEqual(ctx_d.exception.code, LLMErrorCode.INVALID_REQUEST)
        self.assertFalse(ctx_d.exception.retryable)

        # 2. Direct list self-cycle
        cyclic_list: list[object] = []
        cyclic_list.append(cyclic_list)
        with self.assertRaises(LLMError) as ctx_l:
            freeze_json_object({"items": cyclic_list})
        self.assertEqual(ctx_l.exception.code, LLMErrorCode.INVALID_REQUEST)
        self.assertFalse(ctx_l.exception.retryable)

        # 3. Indirect nested cycle: a -> b -> a
        node_a: dict[str, object] = {}
        node_b: dict[str, object] = {"back": [node_a]}
        node_a["next"] = node_b
        with self.assertRaises(LLMError) as ctx_i:
            freeze_json_object(node_a)
        self.assertEqual(ctx_i.exception.code, LLMErrorCode.INVALID_REQUEST)

        # 4. Valid shared non-cyclic reference reused in two places
        shared_leaf = {"type": "string", "enum": ["a", "b"]}
        frozen = freeze_json_object({"first": shared_leaf, "second": shared_leaf})
        self.assertEqual(frozen["first"]["enum"], ("a", "b"))  # type: ignore[index]
        self.assertEqual(frozen["second"]["enum"], ("a", "b"))  # type: ignore[index]

    def test_llm_message_assistant_tool_calls_and_role_invariants(self) -> None:
        tc = LLMToolCallRequest(call_id="call_1", tool_name="sample_check", arguments={"k": "v"})

        # Assistant with content=None and tool_calls is valid
        assistant_msg = LLMMessage(role="assistant", content=None, tool_calls=(tc,))
        self.assertIsNone(assistant_msg.content)
        self.assertEqual(assistant_msg.tool_calls, (tc,))

        # Tool result message with matching tool_call_id is valid
        tool_msg = LLMMessage(role="tool", content='{"status":"ok"}', tool_call_id="call_1")
        self.assertEqual(tool_msg.tool_call_id, "call_1")

        # Reject system role
        with self.assertRaises(LLMError):
            LLMMessage(role="system", content="override")
        # Reject tool_calls on user or tool messages
        with self.assertRaises(LLMError):
            LLMMessage(role="user", content="hi", tool_calls=(tc,))
        with self.assertRaises(LLMError):
            LLMMessage(role="tool", content="res", tool_call_id="call_1", tool_calls=(tc,))
        # Reject content=None without tool_calls
        with self.assertRaises(LLMError):
            LLMMessage(role="assistant", content=None)
        with self.assertRaises(LLMError):
            LLMMessage(role="user", content=None)
        # Reject missing tool_call_id on tool role, or tool_call_id on assistant/user
        with self.assertRaises(LLMError):
            LLMMessage(role="tool", content="res")
        with self.assertRaises(LLMError):
            LLMMessage(role="assistant", content="hi", tool_call_id="call_1")

    def test_llm_response_consistency_invariants(self) -> None:
        tc = LLMToolCallRequest(call_id="call_1", tool_name="sample_check", arguments={})
        valid_tc_resp = LLMResponse(
            content=None,
            tool_calls=(tc,),
            finish_reason=LLMFinishReason.TOOL_CALLS,
            model="m1",
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        )
        self.assertEqual(valid_tc_resp.finish_reason, LLMFinishReason.TOOL_CALLS)
        # usage is immutable
        with self.assertRaises(TypeError):
            valid_tc_resp.usage["total_tokens"] = 999  # type: ignore[index]

        # content=None with empty tool_calls rejected
        with self.assertRaises(LLMError) as ctx1:
            LLMResponse(content=None, tool_calls=(), finish_reason=LLMFinishReason.STOP)
        self.assertEqual(ctx1.exception.code, LLMErrorCode.MALFORMED_RESPONSE)

        # finish_reason=TOOL_CALLS with empty tool_calls rejected
        with self.assertRaises(LLMError) as ctx2:
            LLMResponse(content="text", tool_calls=(), finish_reason=LLMFinishReason.TOOL_CALLS)
        self.assertEqual(ctx2.exception.code, LLMErrorCode.MALFORMED_RESPONSE)

    def test_fake_llm_adapter_protocol_recording_and_errors(self) -> None:
        resp = LLMResponse(content="All clear.", finish_reason=LLMFinishReason.STOP, model="fake")
        err = LLMError(LLMErrorCode.RATE_LIMIT, "slow down", retryable=True, status_code=429)
        fake = FakeLLMAdapter([resp, err])
        self.assertIsInstance(fake, LLMAdapter)

        req = _sample_request()
        self.assertEqual(fake.complete(req), resp)
        with self.assertRaises(LLMError) as ctx:
            fake.complete(req)
        self.assertEqual(ctx.exception.code, LLMErrorCode.RATE_LIMIT)
        self.assertEqual(len(fake.recorded_requests), 2)

        # Exhausted queue raises INVALID_REQUEST
        with self.assertRaises(LLMError) as ctx_empty:
            fake.complete(req)
        self.assertEqual(ctx_empty.exception.code, LLMErrorCode.INVALID_REQUEST)


class TestTokenFactoryConfigAndSecurity(unittest.TestCase):
    def test_from_env_explicit_and_os_environ_default(self) -> None:
        cfg = TokenFactoryConfig.from_env(
            {
                "TF_BASE_URL": "https://token-factory.example.invalid/v1/",
                "TF_API_KEY": "secret-key-123",
                "TF_MODEL": "explicit-model",
            }
        )
        self.assertEqual(cfg.base_url, "https://token-factory.example.invalid/v1")
        self.assertEqual(cfg.model, "explicit-model")
        self.assertNotIn("secret-key-123", repr(cfg))
        self.assertNotIn("secret-key-123", str(cfg))
        self.assertIn("[REDACTED]", repr(cfg))

        # Default reads os.environ when env is None
        with mock.patch.dict(
            os.environ,
            {
                "TF_BASE_URL": "https://token-factory.example.invalid/v1",
                "TF_API_KEY": "env-secret-456",
                "TF_MODEL": "env-model",
            },
            clear=True,
        ):
            env_cfg = TokenFactoryConfig.from_env()
            self.assertEqual(env_cfg.model, "env-model")
            self.assertNotIn("env-secret-456", repr(env_cfg))

        # Missing required vars rejected (no hardcoded model default)
        for missing_key in ("TF_BASE_URL", "TF_API_KEY", "TF_MODEL"):
            env = {
                "TF_BASE_URL": "https://token-factory.example.invalid/v1",
                "TF_API_KEY": "k",
                "TF_MODEL": "m",
            }
            del env[missing_key]
            with self.subTest(missing=missing_key):
                with self.assertRaises(LLMError):
                    TokenFactoryConfig.from_env(env)

    def test_base_url_security_https_loopback_and_forbidden_parts(self) -> None:
        # Loopback HTTP permitted for local development
        for loopback_url in (
            "http://127.0.0.1:8000/v1",
            "http://localhost:8000/v1",
            "http://[::1]:8000/v1",
        ):
            with self.subTest(url=loopback_url):
                cfg = _sample_config(base_url=loopback_url)
                self.assertEqual(cfg.base_url, loopback_url)

        # Valid explicit port accepted
        explicit_port_cfg = _sample_config(base_url="https://host.example:8443/v1")
        self.assertEqual(explicit_port_cfg.base_url, "https://host.example:8443/v1")

        # Non-loopback HTTP, userinfo, query strings, fragments, invalid ports, and bad schemes rejected
        bad_urls = [
            "http://token-factory.example.invalid/v1",
            "https://user:pass@token-factory.example.invalid/v1",
            "https://token-factory.example.invalid/v1?api_key=abc",
            "https://token-factory.example.invalid/v1#section",
            "https://host.example:99999/v1",
            "https://host.example:abc/v1",
            "ftp://token-factory.example.invalid/v1",
        ]
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(LLMError) as ctx:
                    _sample_config(base_url=bad_url)
                self.assertEqual(ctx.exception.code, LLMErrorCode.INVALID_REQUEST)
                self.assertFalse(ctx.exception.retryable)
                self.assertIsNone(ctx.exception.__cause__)
                self.assertIsNone(ctx.exception.__context__)

    def test_endpoint_url_construction_never_invents_v1(self) -> None:
        cases = [
            (
                "https://token-factory.example.invalid/v1",
                "https://token-factory.example.invalid/v1/chat/completions",
            ),
            (
                "https://token-factory.example.invalid/v1/",
                "https://token-factory.example.invalid/v1/chat/completions",
            ),
            (
                "https://token-factory.example.invalid/custom-prefix",
                "https://token-factory.example.invalid/custom-prefix/chat/completions",
            ),
            (
                "https://token-factory.example.invalid/v1/chat/completions",
                "https://token-factory.example.invalid/v1/chat/completions",
            ),
        ]
        for base_url, expected in cases:
            with self.subTest(base_url=base_url):
                adapter = TokenFactoryAdapter(_sample_config(base_url=base_url))
                self.assertEqual(adapter.endpoint_url, expected)

    def test_http_request_repr_redacts_authorization_header(self) -> None:
        req = HTTPRequest(
            url="https://token-factory.example.invalid/v1/chat/completions",
            method="POST",
            headers={
                "Authorization": "Bearer super-secret-key",
                "Content-Type": "application/json",
            },
            body=b"{}",
            timeout_seconds=10.0,
        )
        self.assertNotIn("super-secret-key", repr(req))
        self.assertNotIn("super-secret-key", str(req))
        self.assertIn("[REDACTED]", repr(req))


class TestTokenFactoryAdapterBehavior(unittest.TestCase):
    def test_full_multiturn_assistant_tool_call_round_trip_serialization(self) -> None:
        captured: list[HTTPRequest] = []

        def fake_transport(http_req: HTTPRequest) -> HTTPResponse:
            captured.append(http_req)
            body = {
                "model": "candidate-model-id",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "Diagnosis complete."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 12, "total_tokens": 62},
            }
            return HTTPResponse(status_code=200, body=json.dumps(body).encode("utf-8"))

        tool_def = LLMToolDefinition(
            name="sample_diagnostic",
            description="Run diagnostic",
            parameters_schema={"type": "object", "properties": {"mode": {"type": "string"}}},
        )
        prior_tc = LLMToolCallRequest(
            call_id="call_abc",
            tool_name="sample_diagnostic",
            arguments={"mode": "health", "nested": {"limit": 5}},
        )
        req = _sample_request(
            messages=(
                LLMMessage(role="user", content="Investigate high errors."),
                LLMMessage(role="assistant", content=None, tool_calls=(prior_tc,)),
                LLMMessage(role="tool", content='{"ok": true}', tool_call_id="call_abc"),
            ),
            tools=(tool_def,),
        )

        adapter = TokenFactoryAdapter(_sample_config(), transport=fake_transport)
        self.assertIsInstance(adapter, LLMAdapter)
        resp = adapter.complete(req)

        self.assertEqual(resp.content, "Diagnosis complete.")
        self.assertEqual(resp.finish_reason, LLMFinishReason.STOP)
        self.assertEqual(resp.usage, {"prompt_tokens": 50, "completion_tokens": 12, "total_tokens": 62})

        self.assertEqual(len(captured), 1)
        sent = json.loads(captured[0].body.decode("utf-8"))
        self.assertEqual(sent["model"], "candidate-model-id")
        self.assertEqual(sent["messages"][0], {"role": "system", "content": "Investigate payment-worker safely."})
        self.assertEqual(sent["messages"][2]["role"], "assistant")
        self.assertIsNone(sent["messages"][2]["content"])
        self.assertEqual(sent["messages"][2]["tool_calls"][0]["id"], "call_abc")
        self.assertEqual(
            json.loads(sent["messages"][2]["tool_calls"][0]["function"]["arguments"]),
            {"mode": "health", "nested": {"limit": 5}},
        )
        self.assertEqual(
            sent["messages"][3],
            {"role": "tool", "content": '{"ok": true}', "tool_call_id": "call_abc"},
        )
        self.assertEqual(sent["tools"][0]["function"]["name"], "sample_diagnostic")

    def test_tool_call_normalization_json_string_dict_and_stop_finish_reason(self) -> None:
        wire_payload = {
            "model": "candidate-model-id",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "tc_1",
                                "type": "function",
                                "function": {"name": "tool_a", "arguments": '{"a": 1, "items": [1, 2]}'},
                            },
                            {
                                "id": "tc_2",
                                "type": "function",
                                "function": {"name": "tool_b", "arguments": {"b": "already_decoded"}},
                            },
                        ],
                    },
                    # Provider returned "stop" alongside tool_calls -> normalized to TOOL_CALLS
                    "finish_reason": "stop",
                }
            ],
        }
        adapter = TokenFactoryAdapter(
            _sample_config(),
            transport=lambda _: HTTPResponse(200, json.dumps(wire_payload).encode("utf-8")),
        )
        resp = adapter.complete(_sample_request())
        self.assertEqual(resp.finish_reason, LLMFinishReason.TOOL_CALLS)
        self.assertEqual(len(resp.tool_calls), 2)
        self.assertEqual(resp.tool_calls[0].arguments["a"], 1)
        self.assertEqual(resp.tool_calls[0].arguments["items"], (1, 2))
        self.assertEqual(resp.tool_calls[1].arguments["b"], "already_decoded")

    def test_malformed_responses_sanitized_with_no_exception_chain(self) -> None:
        bad_bodies = [
            b"not-json-at-all",
            json.dumps({"choices": []}).encode("utf-8"),
            json.dumps({"choices": [{"message": {"role": "assistant", "content": None}, "finish_reason": "stop"}]}).encode("utf-8"),
            json.dumps({"choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "tool_calls"}]}).encode("utf-8"),
            json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {"id": "tc_1", "function": {"name": "t", "arguments": "{bad json"}}
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            ).encode("utf-8"),
            json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {"id": "tc_1", "function": {"name": "t", "arguments": "[1, 2, 3]"}}
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            ).encode("utf-8"),
        ]
        for body in bad_bodies:
            with self.subTest(body=body[:40]):
                adapter = TokenFactoryAdapter(
                    _sample_config(),
                    transport=lambda _, b=body: HTTPResponse(200, b),
                )
                with self.assertRaises(LLMError) as ctx:
                    adapter.complete(_sample_request())
                self.assertEqual(ctx.exception.code, LLMErrorCode.MALFORMED_RESPONSE)
                self.assertTrue(ctx.exception.retryable)
                self.assertIsNone(ctx.exception.__cause__)
                self.assertIsNone(ctx.exception.__context__)

    def test_http_error_classification_secret_redaction_and_no_hidden_retry(self) -> None:
        secret = "tf-super-secret-999"
        cases = [
            (401, LLMErrorCode.AUTHENTICATION, False),
            (403, LLMErrorCode.AUTHENTICATION, False),
            (408, LLMErrorCode.TIMEOUT, True),
            (429, LLMErrorCode.RATE_LIMIT, True),
            (500, LLMErrorCode.HTTP_ERROR, True),
            (503, LLMErrorCode.HTTP_ERROR, True),
            (400, LLMErrorCode.HTTP_ERROR, False),
            (302, LLMErrorCode.HTTP_ERROR, False),
        ]
        for status, expected_code, expected_retryable in cases:
            with self.subTest(status=status):
                call_count = 0

                def transport(_req: HTTPRequest, s: int = status) -> HTTPResponse:
                    nonlocal call_count
                    call_count += 1
                    err_body = json.dumps(
                        {"error": {"type": "provider_err", "message": f"Rejected key {secret}"}}
                    ).encode("utf-8")
                    return HTTPResponse(status_code=s, body=err_body)

                adapter = TokenFactoryAdapter(_sample_config(api_key=secret), transport=transport)
                with self.assertRaises(LLMError) as ctx:
                    adapter.complete(_sample_request())
                self.assertEqual(call_count, 1)  # Adapter must NEVER run its own retry loop
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(ctx.exception.retryable, expected_retryable)
                self.assertEqual(ctx.exception.status_code, status)
                self.assertNotIn(secret, str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertIsNone(ctx.exception.__context__)

    def test_urllib_transport_httperror_timeout_redirect_and_sanitized_chains(self) -> None:
        http_req = HTTPRequest(
            url="https://token-factory.example.invalid/v1/chat/completions",
            method="POST",
            headers={"Authorization": "Bearer secret-abc"},
            body=b"{}",
            timeout_seconds=5.0,
        )

        # 1. HTTPError caught BEFORE URLError and returned as HTTPResponse
        http_err = urllib.error.HTTPError(
            url=http_req.url,
            code=408,
            msg="Request Timeout",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"error":{"message":"timeout"}}'),
        )
        with mock.patch.object(tf_module._NO_REDIRECT_OPENER, "open", side_effect=http_err):
            resp = urllib_transport(http_req)
            self.assertEqual(resp.status_code, 408)
            self.assertIn(b"timeout", resp.body)

        # 2. Timeout wrapped inside URLError.reason -> TIMEOUT (retryable), no __context__/__cause__
        wrapped_timeout = urllib.error.URLError(socket.timeout("timed out with secret-abc"))
        with mock.patch.object(tf_module._NO_REDIRECT_OPENER, "open", side_effect=wrapped_timeout):
            with self.assertRaises(LLMError) as ctx_to:
                urllib_transport(http_req)
            self.assertEqual(ctx_to.exception.code, LLMErrorCode.TIMEOUT)
            self.assertTrue(ctx_to.exception.retryable)
            self.assertIsNone(ctx_to.exception.__cause__)
            self.assertIsNone(ctx_to.exception.__context__)
            self.assertNotIn("secret-abc", str(ctx_to.exception))

        # 3. Non-timeout URLError -> TRANSPORT (retryable), no __context__/__cause__
        conn_err = urllib.error.URLError(OSError("connection refused secret-abc"))
        with mock.patch.object(tf_module._NO_REDIRECT_OPENER, "open", side_effect=conn_err):
            with self.assertRaises(LLMError) as ctx_tr:
                urllib_transport(http_req)
            self.assertEqual(ctx_tr.exception.code, LLMErrorCode.TRANSPORT)
            self.assertTrue(ctx_tr.exception.retryable)
            self.assertIsNone(ctx_tr.exception.__cause__)
            self.assertIsNone(ctx_tr.exception.__context__)
            self.assertNotIn("secret-abc", str(ctx_tr.exception))

        # 4. Real _NoRedirectHandler via _NO_REDIRECT_OPENER rejects 301, 302, 303, 307, 308
        https_handler = next(
            h for h in tf_module._NO_REDIRECT_OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)
        )
        for status_code in (301, 302, 303, 307, 308):
            with self.subTest(redirect_code=status_code):
                headers = email.message.Message()
                headers["Location"] = "https://other-origin.example.invalid/steal"
                fake_resp = urllib.response.addinfourl(
                    io.BytesIO(b"redirect"),
                    headers,
                    http_req.url,
                    code=status_code,
                )
                fake_resp.msg = "Redirect"  # type: ignore[attr-defined]
                with mock.patch.object(https_handler, "https_open", return_value=fake_resp) as open_mock:
                    with self.assertRaises(LLMError) as ctx_redir:
                        urllib_transport(http_req)
                    self.assertEqual(open_mock.call_count, 1)  # Redirect never followed
                    self.assertEqual(ctx_redir.exception.code, LLMErrorCode.HTTP_ERROR)
                    self.assertFalse(ctx_redir.exception.retryable)
                    self.assertEqual(ctx_redir.exception.status_code, status_code)
                    self.assertIsNone(ctx_redir.exception.__cause__)
                    self.assertIsNone(ctx_redir.exception.__context__)

    def test_injected_transport_raw_exceptions_and_3xx_responses_sanitized(self) -> None:
        secret = "tf-injected-secret-777"
        raw_exception_cases = [
            (TimeoutError(f"timed out {secret}"), LLMErrorCode.TIMEOUT, True),
            (socket.timeout(f"socket timeout {secret}"), LLMErrorCode.TIMEOUT, True),
            (OSError(f"connection reset {secret}"), LLMErrorCode.TRANSPORT, True),
        ]
        for exc, expected_code, expected_retryable in raw_exception_cases:
            with self.subTest(exc=type(exc).__name__):
                def failing_transport(_req: HTTPRequest, e: Exception = exc) -> HTTPResponse:
                    raise e

                adapter = TokenFactoryAdapter(_sample_config(api_key=secret), transport=failing_transport)
                with self.assertRaises(LLMError) as ctx:
                    adapter.complete(_sample_request())
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(ctx.exception.retryable, expected_retryable)
                self.assertNotIn(secret, str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertIsNone(ctx.exception.__context__)

        # Injected transport returning 3xx HTTPResponse is also rejected as non-retryable HTTP_ERROR
        for code in (301, 302, 303, 307, 308):
            with self.subTest(injected_redirect_code=code):
                adapter = TokenFactoryAdapter(
                    _sample_config(api_key=secret),
                    transport=lambda _req, c=code: HTTPResponse(status_code=c, body=b""),
                )
                with self.assertRaises(LLMError) as ctx_3xx:
                    adapter.complete(_sample_request())
                self.assertEqual(ctx_3xx.exception.code, LLMErrorCode.HTTP_ERROR)
                self.assertFalse(ctx_3xx.exception.retryable)
                self.assertEqual(ctx_3xx.exception.status_code, code)
                self.assertIsNone(ctx_3xx.exception.__cause__)
                self.assertIsNone(ctx_3xx.exception.__context__)


if __name__ == "__main__":
    unittest.main()
