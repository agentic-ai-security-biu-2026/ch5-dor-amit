"""Strict Content-Length handling for Watchtower's HTTP servers.

A request body is read only after its length is validated. Accepted: no header (length 0), or a
header of ASCII digits only, sent once, no larger than the server's limit. Rejected before any read:
empty, signed (+5, -1), non-numeric, repeated headers, and oversized values. Reading with a negative
length makes http.server wait for EOF, and a short body makes it wait for bytes that never arrive,
so the parser must refuse these before the read happens.
"""
from __future__ import annotations

import re

_DIGITS = re.compile(r"[0-9]{1,10}")


class BodyLengthError(ValueError):
    def __init__(self, message: str, too_large: bool = False) -> None:
        super().__init__(message)
        self.too_large = too_large


def parse_content_length(headers, max_bytes: int) -> int:
    """Return the body length to read. Raises BodyLengthError; the caller must answer 400 and close."""
    values = headers.get_all("Content-Length") or []
    if not values:
        return 0
    if len(values) > 1:
        raise BodyLengthError("Content-Length must appear once")
    raw = values[0]
    if not _DIGITS.fullmatch(raw):
        raise BodyLengthError("Content-Length must be a non-negative integer")
    length = int(raw)
    if length > max_bytes:
        raise BodyLengthError("body too large", too_large=True)
    return length
