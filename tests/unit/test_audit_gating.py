"""Unit: the test-only fake Audit verifier cannot be used outside isolated synthetic test runs.

Checks:
  - the fake refuses to construct without WATCHTOWER_TEST_MODE=isolated_synthetic;
  - the approval configuration loader never selects the fake, with or without a test flag;
  - no module under watchtower/ references the fake or the tests package.
"""
import os
import pathlib
import unittest
from unittest import mock

from tests.support.fake_audit import FakeAuditVerifier
from watchtower.approval.audit_client import AuditClient
from watchtower.approval.server import load_config
from watchtower.approval.service import NoAuditService
from watchtower.identity.registry import TOKEN_ENV

import secrets

REPO = pathlib.Path(__file__).resolve().parents[2]
TOKENS = {
    "WATCHTOWER_TOKEN_ONCALL_ENGINEER": secrets.token_hex(32),
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": secrets.token_hex(32),
    "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": secrets.token_hex(32),
}


class FakeGateTests(unittest.TestCase):
    def test_fake_refuses_without_test_flag(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                FakeAuditVerifier()

    def test_fake_refuses_with_any_other_flag_value(self) -> None:
        for value in ("", "1", "production", "isolated_synthetic "):
            with self.subTest(value=value):
                with mock.patch.dict(os.environ, {"WATCHTOWER_TEST_MODE": value}):
                    with self.assertRaises(RuntimeError):
                        FakeAuditVerifier()

    def test_fake_constructs_only_with_exact_test_flag(self) -> None:
        with mock.patch.dict(os.environ, {"WATCHTOWER_TEST_MODE": "isolated_synthetic"}):
            self.assertIsInstance(FakeAuditVerifier(), FakeAuditVerifier)


class ConfigNeverSelectsFakeTests(unittest.TestCase):
    def test_no_audit_url_means_fail_closed_default(self) -> None:
        with mock.patch.dict(os.environ, {"WATCHTOWER_TEST_MODE": "isolated_synthetic"}):
            cfg = load_config(dict(TOKENS))
        self.assertIsInstance(cfg["audit"], NoAuditService)
        self.assertNotIsInstance(cfg["audit"], FakeAuditVerifier)

    def test_audit_url_selects_the_real_client(self) -> None:
        cfg = load_config(dict(TOKENS, APPROVAL_AUDIT_URL="https://audit.example.invalid"))
        self.assertIsInstance(cfg["audit"], AuditClient)
        self.assertNotIsInstance(cfg["audit"], FakeAuditVerifier)

    def test_malformed_audit_url_refuses_to_start(self) -> None:
        from watchtower.approval.server import ConfigError
        with self.assertRaises(ConfigError):
            load_config(dict(TOKENS, APPROVAL_AUDIT_URL="file:///tmp/x"))


class PackageIsolationTests(unittest.TestCase):
    def test_watchtower_package_never_references_the_fake_or_tests(self) -> None:
        offenders = []
        for path in (REPO / "watchtower").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "FakeAuditVerifier" in text or "tests.support" in text or "from tests" in text:
                offenders.append(str(path.relative_to(REPO)))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
