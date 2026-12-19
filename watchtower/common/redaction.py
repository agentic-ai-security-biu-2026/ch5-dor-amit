"""Layer 6 output redaction: one deterministic, regex-based function shared by two call sites.

Call sites (and only these):
  1. Tool Backend, on every tool result before it leaves the backend (watchtower/tools/backend.py execute).
  2. Agent CLI, on the JSON it writes to stdout (watchtower/agent/__main__.py).

Behaviour:
  - Only string VALUES are scanned. Dict keys are never changed.
  - Values under identifier keys (`*_id`, `*_ids`, `*_ref`, `*_refs`, and the named ID fields) are never
    scanned or changed, so execution, evidence, call, incident, approval and event IDs stay exact.
  - A match is replaced in place with "[REDACTED]". Surrounding text is kept, and a whole response is never
    dropped or rejected.
  - A redacted result gets `output_filter: {flagged: true, findings: [...]}` at its top level. Findings hold a
    pattern name, a field path and a count. They never hold the matched text.
  - Pattern matching is best effort, not a complete DLP guarantee. Secrets in formats not listed here pass
    through unchanged.

Patterns (applied in this order):
  private_key_block   PEM private key block, from BEGIN through END. Without END, to the end of the string.
  bearer_token        "Bearer <token>": the token must be 16+ characters of token characters and contain a digit.
                      Plain prose such as "Bearer detection pipeline" does not match.
  aws_access_key      AKIA or ASIA followed by 16 uppercase letters or digits.
  secret_assignment   password, passwd, pwd, api_key, access_key, token or secret, followed by = or : and a
                      value of 8+ characters that contains a digit. The key name is kept; only the value is
                      replaced. Sentences such as "password reset email sent" have no separator and do not match.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_ID_SUFFIXES = ("_id", "_ids", "_ref", "_refs")
_ID_KEYS = frozenset({"execution_id", "evidence_refs", "evidence_ref", "call_id", "incident_id",
                      "approval_id", "event_id"})
_MAX_DEPTH = 32

_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("private_key_block",
     re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.DOTALL),
     "whole"),
    ("bearer_token",
     re.compile(r"(?i)(\bbearer[ \t]+)((?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,})"),
     "group2"),
    ("aws_access_key",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "whole"),
    ("secret_assignment",
     re.compile(r"(?i)((?:password|passwd|pwd|api[_-]?key|access[_-]?key|token|secret)[ \t]*[:=][ \t]*[\"']?)"
                r"((?=[^\s\"',;&]*\d)[^\s\"',;&]{8,})"),
     "group2"),
)


def is_identifier_key(key: object) -> bool:
    """True for keys that hold an identifier. Their values are never scanned."""
    return isinstance(key, str) and (key in _ID_KEYS or key.endswith(_ID_SUFFIXES))


def _replace(match: re.Match[str], mode: str) -> str:
    if mode == "whole":
        return REDACTED
    return match.group(1) + REDACTED


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Redact one string. Returns the new string and a count per pattern name (only patterns that matched)."""
    counts: dict[str, int] = {}
    for name, pattern, mode in _PATTERNS:
        hits = 0

        def _sub(match: re.Match[str], _mode: str = mode) -> str:
            nonlocal hits
            hits += 1
            return _replace(match, _mode)

        text = pattern.sub(_sub, text)
        if hits:
            counts[name] = hits
    return text, counts


def _walk(value: Any, path: str, findings: dict[tuple[str, str], int], depth: int) -> Any:
    if depth > _MAX_DEPTH:
        return value
    if isinstance(value, str):
        new, counts = redact_text(value)
        for name, count in counts.items():
            findings[(name, path)] = findings.get((name, path), 0) + count
        return new
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if is_identifier_key(key):
                out[key] = item
            else:
                child = f"{path}.{key}" if path else str(key)
                out[key] = _walk(item, child, findings, depth + 1)
        return out
    if isinstance(value, list):
        return [_walk(item, f"{path}[{i}]", findings, depth + 1) for i, item in enumerate(value)]
    return value


def redact_value(value: Any, path: str = "") -> tuple[Any, list[dict[str, Any]]]:
    """Redact every string value in a JSON-like structure. Returns (new value, findings).

    Findings are a list of {"pattern", "path", "count"}. They contain no matched text.
    """
    findings: dict[tuple[str, str], int] = {}
    new = _walk(value, path, findings, 0)
    listed = [{"pattern": name, "path": where, "count": count}
              for (name, where), count in sorted(findings.items())]
    return new, listed


def redact_output(payload: dict[str, Any]) -> dict[str, Any]:
    """Redact a top-level response. Attaches output_filter only when something was redacted."""
    redacted, findings = redact_value(payload)
    if findings:
        redacted["output_filter"] = {"flagged": True, "findings": findings}
    return redacted
