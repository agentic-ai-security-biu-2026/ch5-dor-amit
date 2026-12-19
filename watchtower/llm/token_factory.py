"""OpenAI-compatible Token Factory LLM Adapter using Python stdlib only (Owner A).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Security properties:
- Requires HTTPS for all non-loopback endpoints; HTTP is allowed only for loopback.
- Rejects base URLs with embedded credentials (userinfo), query strings, or fragments.
- Rejects all HTTP 3xx redirects so Authorization headers cannot be forwarded.
- Performs NO internal retry loop (Harness BudgetTracker owns retry budgets).
- Redacts API keys and sensitive headers in repr/str/errors and raises sanitized
  LLMError outside except blocks so neither __context__ nor __cause__ retains
  low-level exceptions or sensitive payloads.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Mapping

from .adapter import (
    LLMError,
    LLMErrorCode,
    LLMFinishReason,
    LLMMessage,
    LLMRequest,
    LLMResponse,
    LLMToolCallRequest,
    unfreeze_json_value,
)

DEFAULT_TIMEOUT_SECONDS = 30.0
_MAX_ERROR_BODY_BYTES = 4096
_MAX_SANITIZED_ERROR_MSG_CHARS = 240
_SENSITIVE_HEADER_MARKERS = ("auth", "key", "token", "secret")


def _is_loopback_host(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL must be a non-empty URL string.",
            retryable=False,
        )
    cleaned = base_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            f"TF_BASE_URL must use https (or http for loopback), got scheme '{scheme}'.",
            retryable=False,
        )
    if not parsed.hostname:
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL must include a valid hostname.",
            retryable=False,
        )
    port_error: LLMError | None = None
    try:
        _ = parsed.port
    except ValueError:
        port_error = LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL contains an invalid or out-of-range port.",
            retryable=False,
        )
    if port_error is not None:
        raise port_error
    if parsed.username is not None or parsed.password is not None:
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL must not contain embedded credentials (userinfo).",
            retryable=False,
        )
    if parsed.query:
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL must not contain a query string.",
            retryable=False,
        )
    if parsed.fragment:
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL must not contain a URL fragment.",
            retryable=False,
        )
    if scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "TF_BASE_URL requires https for non-loopback endpoints.",
            retryable=False,
        )
    return cleaned.rstrip("/")


def _redact_secret(text: str, secret: str) -> str:
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    redacted: dict[str, str] = {}
    for key, value in headers.items():
        lower_key = key.lower()
        if any(marker in lower_key for marker in _SENSITIVE_HEADER_MARKERS):
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = value
    return redacted


@dataclass(frozen=True)
class TokenFactoryConfig:
    """Environment-driven configuration for TokenFactoryAdapter (no hardcoded model)."""

    base_url: str
    api_key: str
    model: str
    default_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        normalized_url = _validate_base_url(self.base_url)
        object.__setattr__(self, "base_url", normalized_url)

        if not isinstance(self.api_key, str) or not self.api_key.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "TF_API_KEY must be a non-empty string.",
                retryable=False,
            )
        if not isinstance(self.model, str) or not self.model.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "TF_MODEL must be a non-empty string (no hardcoded model default).",
                retryable=False,
            )
        if (
            not isinstance(self.default_timeout_seconds, (int, float))
            or isinstance(self.default_timeout_seconds, bool)
            or not math.isfinite(self.default_timeout_seconds)
            or self.default_timeout_seconds <= 0.0
        ):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "default_timeout_seconds must be a finite positive number.",
                retryable=False,
            )

    def __repr__(self) -> str:
        return (
            f"TokenFactoryConfig(base_url={self.base_url!r}, api_key='[REDACTED]', "
            f"model={self.model!r}, default_timeout_seconds={self.default_timeout_seconds!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TokenFactoryConfig:
        """Load TokenFactoryConfig from ``env`` (defaults to ``os.environ``).

        Does not read or parse ``.env`` files; variables must be exported into the
        process environment or passed explicitly via ``env``.
        """
        source = os.environ if env is None else env
        base_url = source.get("TF_BASE_URL", "")
        api_key = source.get("TF_API_KEY", "")
        model = source.get("TF_MODEL", "")
        raw_timeout = source.get("TF_TIMEOUT_SECONDS", "")

        timeout = DEFAULT_TIMEOUT_SECONDS
        if raw_timeout != "":
            parse_err: LLMError | None = None
            try:
                timeout = float(raw_timeout)
            except ValueError:
                parse_err = LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    "TF_TIMEOUT_SECONDS must be a valid finite positive number.",
                    retryable=False,
                )
            if parse_err is not None:
                raise parse_err

        return cls(
            base_url=base_url,
            api_key=api_key,
            model=model,
            default_timeout_seconds=timeout,
        )


@dataclass(frozen=True)
class HTTPRequest:
    """Redacted HTTP request passed to an injectable HTTPTransport."""

    url: str
    method: str
    headers: Mapping[str, str]
    body: bytes
    timeout_seconds: float

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = _redact_headers(self.headers)
        return (
            f"HTTPRequest(url={self.url!r}, method={self.method!r}, "
            f"headers={safe_headers!r}, body_bytes={len(self.body)}, "
            f"timeout_seconds={self.timeout_seconds!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class HTTPResponse:
    """Raw HTTP response returned by an HTTPTransport."""

    status_code: int
    body: bytes


HTTPTransport = Callable[[HTTPRequest], HTTPResponse]


class _RedirectBlockedError(Exception):
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"Redirect {status_code} blocked")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _reject_redirect(self, code: int):  # type: ignore[no-untyped-def]
        raise _RedirectBlockedError(int(code))

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return self._reject_redirect(code)

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        return self._reject_redirect(code)

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[override]
        return self._reject_redirect(code)

    def http_error_303(self, req, fp, code, msg, headers):  # type: ignore[override]
        return self._reject_redirect(code)

    def http_error_307(self, req, fp, code, msg, headers):  # type: ignore[override]
        return self._reject_redirect(code)

    def http_error_308(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        return self._reject_redirect(code)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def urllib_transport(request: HTTPRequest) -> HTTPResponse:
    """Stdlib HTTPTransport using urllib.request with redirects disabled.

    Raises sanitized LLMError outside except blocks so neither __context__ nor
    __cause__ retains low-level urllib/socket exceptions.
    """
    urllib_req = urllib.request.Request(
        url=request.url,
        data=request.body,
        headers=dict(request.headers),
        method=request.method,
    )
    error_to_raise: LLMError | None = None
    response: HTTPResponse | None = None

    try:
        with _NO_REDIRECT_OPENER.open(urllib_req, timeout=request.timeout_seconds) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            response = HTTPResponse(status_code=int(status), body=resp.read())
    except _RedirectBlockedError as exc:
        error_to_raise = LLMError(
            LLMErrorCode.HTTP_ERROR,
            f"HTTP redirect ({exc.status_code}) rejected to prevent credential forwarding.",
            retryable=False,
            status_code=exc.status_code,
        )
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read(_MAX_ERROR_BODY_BYTES)
        except Exception:
            err_body = b""
        response = HTTPResponse(status_code=int(exc.code), body=err_body)
    except (TimeoutError, socket.timeout):
        error_to_raise = LLMError(
            LLMErrorCode.TIMEOUT,
            "Token Factory request timed out.",
            retryable=True,
        )
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            error_to_raise = LLMError(
                LLMErrorCode.TIMEOUT,
                "Token Factory request timed out.",
                retryable=True,
            )
        else:
            error_to_raise = LLMError(
                LLMErrorCode.TRANSPORT,
                "Token Factory transport error.",
                retryable=True,
            )
    except OSError:
        error_to_raise = LLMError(
            LLMErrorCode.TRANSPORT,
            "Token Factory transport error.",
            retryable=True,
        )

    if error_to_raise is not None:
        raise error_to_raise
    assert response is not None
    return response


def _build_chat_completions_url(base_url: str) -> str:
    if base_url.endswith("/chat/completions"):
        return base_url
    return f"{base_url}/chat/completions"


def _serialize_message(message: LLMMessage) -> dict[str, object]:
    payload: dict[str, object] = {"role": message.role, "content": message.content}
    if message.name is not None:
        payload["name"] = message.name
    if message.role == "tool":
        payload["tool_call_id"] = message.tool_call_id
    if message.tool_calls:
        payload["tool_calls"] = [
            {
                "id": tc.call_id,
                "type": "function",
                "function": {
                    "name": tc.tool_name,
                    "arguments": json.dumps(
                        unfreeze_json_value(tc.arguments), sort_keys=True
                    ),
                },
            }
            for tc in message.tool_calls
        ]
    return payload


def _extract_sanitized_provider_error(
    body: bytes, *, secret: str
) -> tuple[str | None, str]:
    provider_type: str | None = None
    summary = "Provider returned an HTTP error."
    try:
        decoded = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return None, summary

    if isinstance(decoded, dict):
        err_obj = decoded.get("error")
        if isinstance(err_obj, dict):
            raw_type = err_obj.get("type")
            if isinstance(raw_type, str) and raw_type.strip():
                provider_type = _redact_secret(raw_type.strip(), secret)[:80]
            raw_msg = err_obj.get("message")
            if isinstance(raw_msg, str) and raw_msg.strip():
                sanitized = _redact_secret(raw_msg.strip(), secret)
                summary = sanitized[:_MAX_SANITIZED_ERROR_MSG_CHARS]
    return provider_type, summary


def _classify_http_error(
    status_code: int, body: bytes, *, secret: str
) -> LLMError:
    provider_type, detail = _extract_sanitized_provider_error(body, secret=secret)
    if 300 <= status_code < 400:
        return LLMError(
            LLMErrorCode.HTTP_ERROR,
            f"HTTP redirect ({status_code}) rejected to prevent credential forwarding.",
            retryable=False,
            status_code=status_code,
            provider_error_type=provider_type,
        )
    if status_code in (401, 403):
        return LLMError(
            LLMErrorCode.AUTHENTICATION,
            f"Token Factory authentication failed (HTTP {status_code}): {detail}",
            retryable=False,
            status_code=status_code,
            provider_error_type=provider_type,
        )
    if status_code == 408:
        return LLMError(
            LLMErrorCode.TIMEOUT,
            f"Token Factory request timed out (HTTP 408): {detail}",
            retryable=True,
            status_code=status_code,
            provider_error_type=provider_type,
        )
    if status_code == 429:
        return LLMError(
            LLMErrorCode.RATE_LIMIT,
            f"Token Factory rate limit exceeded (HTTP 429): {detail}",
            retryable=True,
            status_code=status_code,
            provider_error_type=provider_type,
        )
    if 500 <= status_code <= 599:
        return LLMError(
            LLMErrorCode.HTTP_ERROR,
            f"Token Factory server error (HTTP {status_code}): {detail}",
            retryable=True,
            status_code=status_code,
            provider_error_type=provider_type,
        )
    return LLMError(
        LLMErrorCode.HTTP_ERROR,
        f"Token Factory request failed (HTTP {status_code}): {detail}",
        retryable=False,
        status_code=status_code,
        provider_error_type=provider_type,
    )


def _map_finish_reason(raw: object, *, has_tool_calls: bool) -> LLMFinishReason:
    mapping = {
        "stop": LLMFinishReason.STOP,
        "tool_calls": LLMFinishReason.TOOL_CALLS,
        "length": LLMFinishReason.LENGTH,
        "content_filter": LLMFinishReason.CONTENT_FILTER,
    }
    mapped = mapping.get(raw, LLMFinishReason.OTHER) if isinstance(raw, str) else LLMFinishReason.OTHER
    if has_tool_calls and mapped == LLMFinishReason.STOP:
        return LLMFinishReason.TOOL_CALLS
    return mapped


class TokenFactoryAdapter:
    """Provider-neutral LLMAdapter backed by an OpenAI-compatible Token Factory endpoint."""

    def __init__(
        self,
        config: TokenFactoryConfig,
        *,
        transport: HTTPTransport = urllib_transport,
    ) -> None:
        if not isinstance(config, TokenFactoryConfig):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "config must be a TokenFactoryConfig.",
                retryable=False,
            )
        self._config = config
        self._transport = transport
        self._endpoint_url = _build_chat_completions_url(config.base_url)

    @property
    def endpoint_url(self) -> str:
        return self._endpoint_url

    def complete(self, request: LLMRequest) -> LLMResponse:
        if not isinstance(request, LLMRequest):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                f"Expected LLMRequest, got {request!r}.",
                retryable=False,
            )

        messages_payload: list[dict[str, object]] = [
            {"role": "system", "content": request.system_instructions}
        ]
        messages_payload.extend(_serialize_message(m) for m in request.messages)

        body_dict: dict[str, object] = {
            "model": self._config.model,
            "messages": messages_payload,
        }
        if request.tools:
            body_dict["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": unfreeze_json_value(tool.parameters_schema),
                    },
                }
                for tool in request.tools
            ]
        if request.temperature is not None:
            body_dict["temperature"] = request.temperature
        if request.max_tokens is not None:
            body_dict["max_tokens"] = request.max_tokens

        http_request = HTTPRequest(
            url=self._endpoint_url,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._config.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            body=json.dumps(body_dict).encode("utf-8"),
            timeout_seconds=request.timeout_seconds,
        )

        transport_error: LLMError | None = None
        http_response: HTTPResponse | None = None
        try:
            http_response = self._transport(http_request)
        except LLMError as exc:
            transport_error = LLMError(
                exc.code,
                _redact_secret(exc.message, self._config.api_key),
                retryable=exc.retryable,
                status_code=exc.status_code,
                provider_error_type=exc.provider_error_type,
            )
        except (TimeoutError, socket.timeout):
            transport_error = LLMError(
                LLMErrorCode.TIMEOUT,
                "Token Factory request timed out.",
                retryable=True,
            )
        except OSError:
            transport_error = LLMError(
                LLMErrorCode.TRANSPORT,
                "Token Factory transport failed.",
                retryable=True,
            )
        except Exception:
            transport_error = LLMError(
                LLMErrorCode.TRANSPORT,
                "Token Factory transport failed.",
                retryable=True,
            )

        if transport_error is not None:
            raise transport_error
        assert http_response is not None

        if http_response.status_code < 200 or http_response.status_code >= 300:
            raise _classify_http_error(
                http_response.status_code,
                http_response.body,
                secret=self._config.api_key,
            )

        return self._parse_response(http_response.body)

    def _parse_response(self, body: bytes) -> LLMResponse:
        parse_error: LLMError | None = None
        payload: object = None
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parse_error = LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory returned non-JSON response body.",
                retryable=True,
            )
        if parse_error is not None:
            raise parse_error

        if not isinstance(payload, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory response root must be a JSON object.",
                retryable=True,
            )

        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory response missing non-empty 'choices' list.",
                retryable=True,
            )
        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory response choice must be a JSON object.",
                retryable=True,
            )

        message = first_choice.get("message")
        if not isinstance(message, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory response choice missing 'message' object.",
                retryable=True,
            )

        raw_content = message.get("content")
        if raw_content is not None and not isinstance(raw_content, str):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "Token Factory response message.content must be a string or null.",
                retryable=True,
            )

        parsed_tool_calls: list[LLMToolCallRequest] = []
        raw_tool_calls = message.get("tool_calls")
        if raw_tool_calls is not None:
            if not isinstance(raw_tool_calls, list):
                raise LLMError(
                    LLMErrorCode.MALFORMED_RESPONSE,
                    "Token Factory response message.tool_calls must be a list.",
                    retryable=True,
                )
            for idx, raw_tc in enumerate(raw_tool_calls):
                parsed_tool_calls.append(self._parse_tool_call(raw_tc, idx))

        finish_reason = _map_finish_reason(
            first_choice.get("finish_reason"),
            has_tool_calls=bool(parsed_tool_calls),
        )

        raw_model = payload.get("model")
        model_name = raw_model if isinstance(raw_model, str) else self._config.model

        usage: dict[str, int] | None = None
        raw_usage = payload.get("usage")
        if isinstance(raw_usage, dict):
            parsed_usage: dict[str, int] = {}
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                val = raw_usage.get(key)
                if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                    parsed_usage[key] = val
            if parsed_usage:
                usage = parsed_usage

        response_error: LLMError | None = None
        result: LLMResponse | None = None
        try:
            result = LLMResponse(
                content=raw_content,
                tool_calls=tuple(parsed_tool_calls),
                finish_reason=finish_reason,
                model=model_name,
                usage=usage,
            )
        except LLMError as exc:
            response_error = LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                _redact_secret(exc.message, self._config.api_key),
                retryable=True,
            )
        if response_error is not None:
            raise response_error
        assert result is not None
        return result

    def _parse_tool_call(self, raw_tc: object, index: int) -> LLMToolCallRequest:
        if not isinstance(raw_tc, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call at index {index} must be a JSON object.",
                retryable=True,
            )
        call_id = raw_tc.get("id")
        if not isinstance(call_id, str) or not call_id.strip():
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call at index {index} missing non-empty 'id'.",
                retryable=True,
            )
        func = raw_tc.get("function")
        if not isinstance(func, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call '{call_id}' missing 'function' object.",
                retryable=True,
            )
        tool_name = func.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call '{call_id}' missing non-empty function.name.",
                retryable=True,
            )

        raw_args = func.get("arguments")
        decoded_args: object = None
        args_error: LLMError | None = None
        if isinstance(raw_args, str):
            try:
                decoded_args = json.loads(raw_args)
            except ValueError:
                args_error = LLMError(
                    LLMErrorCode.MALFORMED_RESPONSE,
                    f"Tool call '{call_id}' has invalid JSON in function.arguments.",
                    retryable=True,
                )
        elif isinstance(raw_args, dict):
            decoded_args = raw_args
        else:
            args_error = LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call '{call_id}' function.arguments must be a JSON string or object.",
                retryable=True,
            )
        if args_error is not None:
            raise args_error

        if not isinstance(decoded_args, dict):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"Tool call '{call_id}' function.arguments must decode to a JSON object.",
                retryable=True,
            )

        tc_error: LLMError | None = None
        tool_call: LLMToolCallRequest | None = None
        try:
            tool_call = LLMToolCallRequest(
                call_id=call_id,
                tool_name=tool_name,
                arguments=decoded_args,
            )
        except LLMError as exc:
            tc_error = LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                _redact_secret(exc.message, self._config.api_key),
                retryable=True,
            )
        if tc_error is not None:
            raise tc_error
        assert tool_call is not None
        return tool_call
