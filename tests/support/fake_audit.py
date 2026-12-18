"""TEST ONLY: fake Audit verifier for isolated synthetic tests. It is never used by watchtower/.

Three guards keep it out of any real run:
  1. It lives under tests/, so the watchtower package cannot import it (checked by a unit test).
  2. The approval configuration loader has no path to it. It only ever gets a verifier that a test
     injects explicitly.
  3. It refuses to construct unless WATCHTOWER_TEST_MODE=isolated_synthetic is set in the process
     environment, the same guardrail the Rev 6 toggles use.

It reports every event as durably recorded, which is not an Audit Service. A test that passes with
this fake shows only that the approval logic uses the ACK correctly, not that anything was audited.
"""
from __future__ import annotations

import os

TEST_MODE_ENV = "WATCHTOWER_TEST_MODE"
REQUIRED_TEST_MODE = "isolated_synthetic"


class FakeAuditVerifier:
    def __init__(self) -> None:
        if os.environ.get(TEST_MODE_ENV) != REQUIRED_TEST_MODE:
            raise RuntimeError(
                "FakeAuditVerifier is test-only: set WATCHTOWER_TEST_MODE=isolated_synthetic "
                "in an isolated synthetic test run")
        self.events: list[dict] = []

    def ack(self, event: dict):
        from watchtower.approval.audit_client import AckReceipt, canonical_sha256
        from watchtower.approval.events import validate_event
        validate_event(event)  # the fake still enforces the envelope, like the real service
        self.events.append(dict(event))
        return AckReceipt(ack_id="ack-" + "0" * 31 + str(len(self.events) % 10),
                          event_id=event["event_id"], payload_sha256=canonical_sha256(event),
                          persisted_at_utc="2026-12-18T12:00:00Z")
