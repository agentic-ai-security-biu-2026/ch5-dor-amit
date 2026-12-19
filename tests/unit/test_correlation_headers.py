"""Unit tests for shared correlation headers (WP8-A4d)."""
from __future__ import annotations

import unittest

from watchtower.common.correlation import (
    CALL_ID_HEADER,
    INCIDENT_ID_HEADER,
    CorrelationError,
    canonical_audit_incident_id,
    correlation_headers,
    extract_correlation_headers,
)


class CorrelationHeaderTests(unittest.TestCase):
    def test_valid_round_trip(self) -> None:
        hdrs = correlation_headers("call-123", "inc-" + "a" * 12)
        self.assertEqual(
            hdrs,
            {CALL_ID_HEADER: "call-123", INCIDENT_ID_HEADER: "inc-" + "a" * 12},
        )
        call_id, inc_id = extract_correlation_headers(hdrs)
        self.assertEqual((call_id, inc_id), ("call-123", "inc-" + "a" * 12))

    def test_missing_or_empty_headers_rejected(self) -> None:
        for hdrs in (
            {},
            {CALL_ID_HEADER: "call-1"},
            {INCIDENT_ID_HEADER: "inc-1"},
            {CALL_ID_HEADER: "", INCIDENT_ID_HEADER: "inc-1"},
            {CALL_ID_HEADER: "call-1", INCIDENT_ID_HEADER: ""},
        ):
            with self.subTest(hdrs=hdrs), self.assertRaises(CorrelationError):
                extract_correlation_headers(hdrs)

    def test_malformed_headers_rejected(self) -> None:
        for bad in ("bad id", "call-1\n", "call-1\r\n", "x" * 65, "a/b", "a:b"):
            with self.subTest(bad=bad):
                with self.assertRaises(CorrelationError):
                    extract_correlation_headers({CALL_ID_HEADER: bad, INCIDENT_ID_HEADER: "inc-1"})
                with self.assertRaises(CorrelationError):
                    extract_correlation_headers({CALL_ID_HEADER: "call-1", INCIDENT_ID_HEADER: bad})

    def test_duplicate_headers_rejected(self) -> None:
        from http.client import HTTPMessage

        msg = HTTPMessage()
        msg.add_header(CALL_ID_HEADER, "call-1")
        msg.add_header(CALL_ID_HEADER, "call-2")
        msg.add_header(INCIDENT_ID_HEADER, "inc-" + "a" * 12)
        with self.assertRaises(CorrelationError):
            extract_correlation_headers(msg)

        msg2 = HTTPMessage()
        msg2.add_header(CALL_ID_HEADER, "call-1")
        msg2.add_header(INCIDENT_ID_HEADER, "inc-" + "a" * 12)
        msg2.add_header(INCIDENT_ID_HEADER, "inc-" + "b" * 12)
        with self.assertRaises(CorrelationError):
            extract_correlation_headers(msg2)

    def test_canonical_audit_incident_id_preserves_rev4(self) -> None:
        good = "inc-" + "f" * 12
        self.assertEqual(canonical_audit_incident_id(good), good)
        self.assertEqual(canonical_audit_incident_id("inc-" + "0" * 64), "inc-" + "0" * 64)
        for non_canonical in (None, "", "inc-1", "inc-flow-1", "INC-" + "a" * 12, "inc-" + "g" * 12):
            with self.subTest(val=non_canonical):
                self.assertIsNone(canonical_audit_incident_id(non_canonical))


if __name__ == "__main__":
    unittest.main()
