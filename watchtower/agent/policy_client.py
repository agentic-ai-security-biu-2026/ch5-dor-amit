"""HTTP Policy Enforcement client implementing PolicyMediator (Milestone A4b Step 2).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Implements ``PolicyMediator`` against frozen ``watchtower/contracts/policy_contract.md``:
- Authenticates outbound requests with ``WATCHTOWER_TOKEN_HARNESS`` (64 lowercase hex).
- Redacts tokens in ``repr``, ``str``, request representations, and all errors, raising
  ``PolicyClientError`` outside ``except`` blocks so ``__context__`` and ``__cause__``
  never retain low-level exceptions or sensitive payloads.
- Rejects all HTTP 3xx redirects, enforces bounded response body reads, and performs
  ZERO automatic retries.
- Enforces ``call_id`` 1-to-1 correlation, ``timestamp_utc`` ASCII ISO-8601 UTC +
  calendar validity, and ``execution_id`` 32-hex format (treated strictly as Policy's
  response record identifier, never by itself proof that a tool executed).
- Independently enforces the frozen Wave 1 ``EXECUTED`` rule: ``ExecutionOutcome.SUCCEEDED``
  is returned ONLY when HTTP 200, ``ok is True``, ``decision == "allow"``,
  ``outcome == "EXECUTED"``, ``isinstance(result, dict)``, no ``error`` field, and
  matching ``call_id`` and ``tool`` all hold simultaneously.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from watchtower.llm.adapter import unfreeze_json_value
from watchtower.llm.token_factory import HTTPRequest, HTTPResponse, HTTPTransport

from .ports import MediatedToolDecision, MediatedToolRequest, MediatedToolResult
from .state import ExecutionOutcome

DEFAULT_POLICY_URL = "http://127.0.0.1:8093"
DEFAULT_MAX_RESPONSE_BYTES = 262_144  # 256 KiB

# Explicit internal Docker Compose hostname(s) documented by the project topology
# (compose.backend-dev.yaml) that may use plaintext HTTP in local lab deployments.
ALLOWED_INTERNAL_HTTP_HOSTS: frozenset[str] = frozenset({"watchtower-policy"})
_ALLOWED_POLICY_PATHS: frozenset[str] = frozenset({"", "/", "/tools/call"})

HARNESS_TOKEN_PATTERN = re.compile(r"^[0-9a-f]{64}$")
POLICY_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
POLICY_EXECUTION_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
ISO_UTC_TIMESTAMP_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)

_ALLOWED_DECISIONS: frozenset[str] = frozenset({"allow", "deny"})
_ALLOWED_WIRE_OUTCOMES: frozenset[str] = frozenset(
    {"EXECUTED", "DENIED", "REJECTED", "UNKNOWN"}
)
_MAX_ERROR_MSG_CHARS = 240


class PolicyClientError(RuntimeError):
    """Sanitized fail-closed error raised on Policy transport, auth, or envelope failures."""


def _make_error(message: str, *, secret: str = "") -> PolicyClientError:
    sanitized = message.replace(secret, "[REDACTED]") if secret else message
    return PolicyClientError(sanitized[:_MAX_ERROR_MSG_CHARS])


def _reject_nonstandard_json_constant(token: str) -> object:
    raise ValueError(f"Non-standard JSON constant is not permitted: {token}")


def _is_allowed_plaintext_http_host(hostname: str) -> bool:
    lowered = hostname.lower()
    if lowered == "localhost" or lowered in ALLOWED_INTERNAL_HTTP_HOSTS:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _validate_policy_url(policy_url: str) -> str:
    if not isinstance(policy_url, str) or not policy_url.strip():
        raise _make_error("POLICY_URL must be a non-empty URL string.")
    cleaned = policy_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise _make_error("POLICY_URL must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise _make_error(
            f"POLICY_URL must use http or https scheme, got '{scheme}'."
        )
    if not parsed.hostname:
        raise _make_error("POLICY_URL must include a valid hostname.")
    if "%" in parsed.hostname:
        raise _make_error(
            "POLICY_URL hostname must not contain percent-encoding or IPv6 zone identifiers."
        )

    invalid_port = False
    try:
        _ = parsed.port
    except ValueError:
        invalid_port = True
    if invalid_port:
        raise _make_error("POLICY_URL contains an invalid or out-of-range port.")

    if parsed.username is not None or parsed.password is not None:
        raise _make_error("POLICY_URL must not contain embedded credentials (userinfo).")
    if parsed.query or "?" in cleaned:
        raise _make_error("POLICY_URL must not contain a query string.")
    if parsed.fragment or "#" in cleaned:
        raise _make_error("POLICY_URL must not contain a URL fragment.")

    if scheme == "http" and not _is_allowed_plaintext_http_host(parsed.hostname):
        raise _make_error(
            "POLICY_URL requires https for non-loopback hosts outside the allowed "
            "internal Compose policy service."
        )

    if "%" in parsed.path or ".." in parsed.path or parsed.path not in _ALLOWED_POLICY_PATHS:
        raise _make_error(
            "POLICY_URL path must be empty, '/', or '/tools/call' without traversal or encoding."
        )

    return cleaned.rstrip("/")


def _build_policy_tools_call_url(base_url: str) -> str:
    if base_url.endswith("/tools/call"):
        return base_url
    return f"{base_url}/tools/call"


def _validate_utc_timestamp(value: object) -> str:
    if not isinstance(value, str) or ISO_UTC_TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise _make_error(
            "Policy response 'timestamp_utc' must match YYYY-MM-DDTHH:MM:SSZ."
        )
    invalid_calendar = False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        invalid_calendar = True
    if invalid_calendar:
        raise _make_error(
            "Policy response 'timestamp_utc' is not a valid calendar UTC timestamp."
        )
    return value


def _validate_error_envelope(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _make_error("Policy error response requires an 'error' object.")
    code = value.get("code")
    message = value.get("message")
    retryable = value.get("retryable")
    if not isinstance(code, str) or not code.strip():
        raise _make_error("Policy error object requires a non-empty string 'code'.")
    if not isinstance(message, str):
        raise _make_error("Policy error object requires a string 'message'.")
    if not isinstance(retryable, bool):
        raise _make_error("Policy error object requires a boolean 'retryable'.")
    return {"code": code, "message": message, "retryable": retryable}


def _serialize_utf8_json(obj: object, *, context_label: str, secret: str = "") -> str:
    failed = False
    serialized = ""
    try:
        serialized = json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False)
        serialized.encode("utf-8")
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        failed = True
    if failed:
        raise _make_error(
            f"Failed to serialize valid UTF-8 JSON for {context_label}.",
            secret=secret,
        )
    return serialized


@dataclass(frozen=True)
class PolicyClientConfig:
    """Immutable configuration for HttpPolicyClient (no default secrets)."""

    harness_token: str
    policy_url: str = DEFAULT_POLICY_URL
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    def __post_init__(self) -> None:
        normalized_url = _validate_policy_url(self.policy_url)
        object.__setattr__(self, "policy_url", normalized_url)

        if (
            not isinstance(self.harness_token, str)
            or HARNESS_TOKEN_PATTERN.fullmatch(self.harness_token) is None
        ):
            raise _make_error(
                "WATCHTOWER_TOKEN_HARNESS is missing or is not 64 lowercase hex characters."
            )
        if (
            not isinstance(self.max_response_bytes, int)
            or isinstance(self.max_response_bytes, bool)
            or self.max_response_bytes <= 0
        ):
            raise _make_error("max_response_bytes must be a positive integer.")

    def __repr__(self) -> str:
        return (
            f"PolicyClientConfig(policy_url={self.policy_url!r}, "
            f"harness_token='[REDACTED]', "
            f"max_response_bytes={self.max_response_bytes!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> PolicyClientConfig:
        """Load PolicyClientConfig from ``env`` (defaults to ``os.environ``)."""
        source = os.environ if env is None else env
        policy_url = (
            source["POLICY_URL"] if "POLICY_URL" in source else DEFAULT_POLICY_URL
        )
        harness_token = source.get("WATCHTOWER_TOKEN_HARNESS", "")
        return cls(
            harness_token=harness_token,
            policy_url=policy_url,
        )


class _PolicyRedirectBlockedError(Exception):
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"Redirect {status_code} blocked")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _reject_redirect(self, code: int):  # type: ignore[no-untyped-def]
        raise _PolicyRedirectBlockedError(int(code))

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


def urllib_policy_transport(
    request: HTTPRequest,
    *,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> HTTPResponse:
    """Stdlib urllib transport for Policy Enforcement with redirects disabled and size cap.

    Raises sanitized ``PolicyClientError`` outside ``except`` blocks so neither
    ``__context__`` nor ``__cause__`` retains low-level exceptions or headers.
    """
    urllib_req = urllib.request.Request(
        url=request.url,
        data=request.body,
        headers=dict(request.headers),
        method=request.method,
    )
    error_to_raise: PolicyClientError | None = None
    response: HTTPResponse | None = None
    read_limit = max_response_bytes + 1

    try:
        with _NO_REDIRECT_OPENER.open(urllib_req, timeout=request.timeout_seconds) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            body_bytes = resp.read(read_limit)
            if len(body_bytes) > max_response_bytes:
                error_to_raise = _make_error(
                    f"Policy response exceeded max_response_bytes ({max_response_bytes})."
                )
            else:
                response = HTTPResponse(status_code=int(status), body=body_bytes)
    except _PolicyRedirectBlockedError as exc:
        error_to_raise = _make_error(
            f"Policy HTTP redirect ({exc.status_code}) rejected to prevent credential forwarding."
        )
    except urllib.error.HTTPError as exc:
        body_too_large = False
        read_failed = False
        err_body = b""
        try:
            err_body = exc.read(read_limit)
            if len(err_body) > max_response_bytes:
                body_too_large = True
        except Exception:
            read_failed = True
        if body_too_large:
            error_to_raise = _make_error(
                f"Policy error response exceeded max_response_bytes ({max_response_bytes})."
            )
        elif read_failed:
            error_to_raise = _make_error("Failed to read Policy HTTP error response body.")
        else:
            response = HTTPResponse(status_code=int(exc.code), body=err_body)
    except (TimeoutError, socket.timeout):
        error_to_raise = _make_error("Policy Enforcement request timed out.")
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            error_to_raise = _make_error("Policy Enforcement request timed out.")
        else:
            error_to_raise = _make_error("Policy Enforcement connection or transport failure.")
    except OSError:
        error_to_raise = _make_error("Policy Enforcement socket or transport failure.")

    if error_to_raise is not None:
        raise error_to_raise
    assert response is not None
    return response


class HttpPolicyClient:
    """Concrete Wave 1 ``PolicyMediator`` client over HTTP/JSON."""

    def __init__(
        self,
        config: PolicyClientConfig,
        *,
        transport: HTTPTransport | None = None,
    ) -> None:
        if not isinstance(config, PolicyClientConfig):
            raise _make_error("config must be a PolicyClientConfig instance.")
        self._config = config
        self._endpoint_url = _build_policy_tools_call_url(config.policy_url)
        if transport is None:
            self._transport: HTTPTransport = lambda req: urllib_policy_transport(
                req, max_response_bytes=self._config.max_response_bytes
            )
        else:
            self._transport = transport

    @property
    def config(self) -> PolicyClientConfig:
        return self._config

    @property
    def endpoint_url(self) -> str:
        return self._endpoint_url

    def mediate_tool_call(
        self,
        request: MediatedToolRequest,
        *,
        timeout_seconds: float,
    ) -> MediatedToolResult:
        """Send one mediated tool call to Policy Enforcement and validate the response."""
        secret = self._config.harness_token

        if not isinstance(request, MediatedToolRequest):
            raise _make_error("request must be a MediatedToolRequest.", secret=secret)
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0.0
        ):
            raise _make_error(
                "timeout_seconds must be a finite positive number.", secret=secret
            )
        if POLICY_ID_PATTERN.fullmatch(request.call_id) is None:
            raise _make_error(
                "MediatedToolRequest.call_id must match ^[A-Za-z0-9_-]{1,64}$.",
                secret=secret,
            )
        if POLICY_ID_PATTERN.fullmatch(request.incident_id) is None:
            raise _make_error(
                "MediatedToolRequest.incident_id must match ^[A-Za-z0-9_-]{1,64}$.",
                secret=secret,
            )

        unfrozen_err: PolicyClientError | None = None
        args_obj: object = None
        try:
            args_obj = unfreeze_json_value(request.arguments)
        except Exception:
            unfrozen_err = _make_error(
                "Failed to unfreeze MediatedToolRequest.arguments.", secret=secret
            )
        if unfrozen_err is not None:
            raise unfrozen_err
        if not isinstance(args_obj, dict):
            raise _make_error(
                "MediatedToolRequest.arguments must serialize to a JSON object.",
                secret=secret,
            )

        wire_payload = {
            "args": args_obj,
            "call_id": request.call_id,
            "incident_id": request.incident_id,
            "tool": request.tool_name,
        }
        request_json = _serialize_utf8_json(
            wire_payload, context_label="Policy request", secret=secret
        )
        http_req = HTTPRequest(
            url=self._endpoint_url,
            method="POST",
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/json",
            },
            body=request_json.encode("utf-8"),
            timeout_seconds=float(timeout_seconds),
        )

        transport_error: PolicyClientError | None = None
        http_resp: HTTPResponse | None = None
        try:
            http_resp = self._transport(http_req)
        except PolicyClientError as exc:
            transport_error = _make_error(str(exc), secret=secret)
        except (TimeoutError, socket.timeout):
            transport_error = _make_error(
                "Policy Enforcement request timed out.", secret=secret
            )
        except Exception as exc:
            transport_error = _make_error(
                f"Policy Enforcement transport raised {type(exc).__name__}.",
                secret=secret,
            )
        if transport_error is not None:
            raise transport_error

        if not isinstance(http_resp, HTTPResponse):
            raise _make_error(
                "Policy transport returned a non-HTTPResponse object.", secret=secret
            )
        status_code = http_resp.status_code
        if not isinstance(status_code, int) or isinstance(status_code, bool):
            raise _make_error("Policy HTTPResponse.status_code must be an int.", secret=secret)
        if not isinstance(http_resp.body, (bytes, bytearray)):
            raise _make_error("Policy HTTPResponse.body must be bytes.", secret=secret)
        if len(http_resp.body) > self._config.max_response_bytes:
            raise _make_error(
                f"Policy response exceeded max_response_bytes ({self._config.max_response_bytes}).",
                secret=secret,
            )
        if 300 <= status_code < 400:
            raise _make_error(
                f"Policy HTTP redirect ({status_code}) rejected.", secret=secret
            )

        parse_failed = False
        body: object = None
        try:
            decoded = bytes(http_resp.body).decode("utf-8")
            body = json.loads(decoded, parse_constant=_reject_nonstandard_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            parse_failed = True
        if parse_failed or not isinstance(body, dict):
            raise _make_error(
                f"Policy returned malformed or non-object JSON (HTTP {status_code}).",
                secret=secret,
            )

        return self._map_response(request=request, status_code=status_code, body=body)

    def _validate_optional_echoed_tool(
        self,
        *,
        request: MediatedToolRequest,
        body: dict[str, object],
    ) -> None:
        if "tool" not in body or body["tool"] is None:
            return
        echoed_tool = body["tool"]
        if not isinstance(echoed_tool, str) or echoed_tool != request.tool_name:
            raise _make_error(
                "Policy response 'tool' does not match trusted MediatedToolRequest.tool_name.",
                secret=self._config.harness_token,
            )

    def _map_response(
        self,
        *,
        request: MediatedToolRequest,
        status_code: int,
        body: dict[str, object],
    ) -> MediatedToolResult:
        secret = self._config.harness_token

        # 1. Mandatory 1-to-1 correlation via call_id
        echoed_call_id = body.get("call_id")
        if not isinstance(echoed_call_id, str) or echoed_call_id != request.call_id:
            raise _make_error(
                f"Policy response missing or mismatched 'call_id' (HTTP {status_code}).",
                secret=secret,
            )

        # 2. Policy response record ID (identifies Policy record, NOT proof tool ran)
        execution_id = body.get("execution_id")
        if (
            not isinstance(execution_id, str)
            or POLICY_EXECUTION_ID_PATTERN.fullmatch(execution_id) is None
        ):
            raise _make_error(
                "Policy response 'execution_id' must be 32 lowercase hex characters.",
                secret=secret,
            )

        # 3. Server timestamp format + calendar validity
        timestamp_utc = _validate_utc_timestamp(body.get("timestamp_utc"))

        # 4. Required envelope booleans & enums
        ok = body.get("ok")
        if not isinstance(ok, bool):
            raise _make_error("Policy response 'ok' must be a boolean.", secret=secret)

        decision = body.get("decision")
        if decision is not None and (
            not isinstance(decision, str) or decision not in _ALLOWED_DECISIONS
        ):
            raise _make_error(
                "Policy response 'decision' must be 'allow', 'deny', or null.",
                secret=secret,
            )

        reason_code = body.get("reason_code")
        if reason_code is not None and (
            not isinstance(reason_code, str) or not reason_code.strip()
        ):
            raise _make_error(
                "Policy response 'reason_code' must be a non-empty string or null.",
                secret=secret,
            )

        wire_outcome = body.get("outcome")
        if not isinstance(wire_outcome, str) or wire_outcome not in _ALLOWED_WIRE_OUTCOMES:
            raise _make_error(
                "Policy response 'outcome' must be EXECUTED, DENIED, REJECTED, or UNKNOWN.",
                secret=secret,
            )

        # Rule 1: Successful execution (HTTP 200 EXECUTED — strict defense-in-depth invariant)
        if status_code == 200:
            echoed_tool = body.get("tool")
            result_obj = body.get("result")
            if (
                ok is not True
                or decision != "allow"
                or wire_outcome != "EXECUTED"
                or not isinstance(echoed_tool, str)
                or echoed_tool != request.tool_name
                or not isinstance(result_obj, dict)
                or "error" in body
            ):
                raise _make_error(
                    "Contradictory or incomplete HTTP 200 Policy response; refusing SUCCEEDED attribution.",
                    secret=secret,
                )
            content = _serialize_utf8_json(
                result_obj, context_label="Policy tool result", secret=secret
            )
            return MediatedToolResult(
                execution_id=execution_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                decision=MediatedToolDecision.ALLOWED,
                outcome=ExecutionOutcome.SUCCEEDED,
                content=content,
                timestamp_utc=timestamp_utc,
                safe_to_retry=False,
                reason=reason_code or "allowed_read_only",
            )

        # Rule 2: Denied (HTTP 403 DENIED — Policy denial or downstream Gateway/Backend denial)
        if status_code == 403:
            if (
                ok is not False
                or wire_outcome != "DENIED"
                or decision not in ("deny", "allow")
                or "result" in body
            ):
                raise _make_error(
                    "Contradictory or malformed HTTP 403 Policy response.",
                    secret=secret,
                )
            self._validate_optional_echoed_tool(request=request, body=body)
            error_obj = _validate_error_envelope(body.get("error"))
            effective_reason = (
                (reason_code or str(error_obj["code"]))
                if decision == "deny"
                else f"downstream_denied:{error_obj['code']}"
            )
            denied_payload = {
                "decision": decision,
                "error": error_obj,
                "ok": False,
                "outcome": "DENIED",
                "reason_code": reason_code,
            }
            content = _serialize_utf8_json(
                denied_payload, context_label="Policy denial payload", secret=secret
            )
            return MediatedToolResult(
                execution_id=execution_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                decision=MediatedToolDecision.DENIED,
                outcome=ExecutionOutcome.DENIED,
                content=content,
                timestamp_utc=timestamp_utc,
                safe_to_retry=False,
                reason=effective_reason,
            )

        # Rule 3: Pre-execution rejection after Policy allow (HTTP 400 or 404 REJECTED)
        if status_code in (400, 404):
            if (
                ok is not False
                or decision != "allow"
                or wire_outcome != "REJECTED"
                or "result" in body
            ):
                raise _make_error(
                    f"Pre-decision or inconsistent HTTP {status_code} Policy response.",
                    secret=secret,
                )
            self._validate_optional_echoed_tool(request=request, body=body)
            error_obj = _validate_error_envelope(body.get("error"))
            rejected_payload = {
                "decision": "allow",
                "error": error_obj,
                "ok": False,
                "outcome": "REJECTED",
                "reason_code": reason_code,
            }
            content = _serialize_utf8_json(
                rejected_payload, context_label="Policy rejection payload", secret=secret
            )
            return MediatedToolResult(
                execution_id=execution_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                decision=MediatedToolDecision.ALLOWED,
                outcome=ExecutionOutcome.FAILED,
                content=content,
                timestamp_utc=timestamp_utc,
                safe_to_retry=False,
                reason=str(error_obj["code"]),
            )

        # Rule 4: 401, other 4xx, 500/502/503, UNKNOWN, or unexpected status -> fail closed
        raise _make_error(
            f"Policy returned unconfirmed or non-attributable status HTTP {status_code} "
            f"(outcome={wire_outcome}).",
            secret=secret,
        )
