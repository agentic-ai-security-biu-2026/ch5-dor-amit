"""Unit: the Audit ACK client verifies the Durable ACK (audit contract 4.1) and fails closed otherwise.

A stub HTTP(S)-less server stands in for the Audit Service. It is test-only, listens on loopback, and
is reachable only through the isolated test mode (plain http, WATCHTOWER_TEST_MODE=isolated_synthetic).
It proves this client's checks and nothing about the real Audit Service, which does not exist yet.
"""
import json
import secrets
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.approval.audit_client import AckReceipt, AuditClient, canonical_bytes, canonical_sha256
from watchtower.approval.events import build_event

TOKEN = secrets.token_hex(32)
ACK_ID = "ack-" + "b" * 32


def make_event() -> dict:
    return build_event(event_type="approval_consumed", severity="high", incident_id="inc-" + "1" * 12,
                       actor="policy_enforcement", actor_provenance="delegated_caller",
                       action="restart_service", decision="consumed", reason_code="approval_consumed",
                       correlation_id="apr-" + "a" * 32, occurred_at_utc="2026-12-18T12:00:00Z",
                       metadata={"call_id": "call-1", "action_binding": "c" * 64})


def good_ack(event: dict, **overrides) -> dict:
    ack = {"ok": True, "durable_ack": True, "status": "durably_persisted", "ack_id": ACK_ID,
           "event_id": event["event_id"], "payload_sha256": canonical_sha256(event),
           "persisted_at_utc": "2026-12-18T12:00:01Z", "idempotent_replay": False}
    ack.update(overrides)
    return ack


class StubAudit:
    """Test-only stand-in for the Audit Service. Records what it received."""

    def __init__(self, reply) -> None:
        self.reply = reply  # callable(raw_body: bytes, event: dict) -> (status, bytes)
        self.received: list[tuple[str, str, dict]] = []  # (path, auth, event)
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                event = json.loads(raw)
                stub.received.append((self.path, self.headers.get("Authorization", ""), event))
                status, body = stub.reply(raw, event)
                try:
                    self.send_response(status)
                    self.send_header("Location", "http://127.0.0.1:9/elsewhere")  # used by redirect tests
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def ok_reply(code: int = 201, **overrides):
    def reply(raw, event):
        return code, json.dumps(good_ack(event, **overrides)).encode()
    return reply


def client_for(url: str) -> AuditClient:
    return AuditClient(url, TOKEN, allow_plain_http=True, timeout=2)


def closed_url() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


class AuditClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = None

    def tearDown(self) -> None:
        if self.stub is not None:
            self.stub.close()

    def serve(self, reply) -> AuditClient:
        self.stub = StubAudit(reply)
        return client_for(self.stub.url)

    def test_matching_durable_ack_returns_receipt_and_sends_exact_bytes(self) -> None:
        client = self.serve(ok_reply(201))
        event = make_event()
        receipt = client.ack(event)
        self.assertEqual(receipt, AckReceipt(ack_id=ACK_ID, event_id=event["event_id"],
                                             payload_sha256=canonical_sha256(event),
                                             persisted_at_utc="2026-12-18T12:00:01Z"))
        path, auth, sent = self.stub.received[0]
        self.assertEqual(path, "/audit/events")
        self.assertEqual(auth, f"Bearer {TOKEN}")
        self.assertEqual(sent, event)

    def test_idempotent_replay_200_is_accepted_only_when_marked_replay(self) -> None:
        self.assertIsNotNone(self.serve(ok_reply(200, idempotent_replay=True)).ack(make_event()))
        self.stub.close()
        self.stub = None
        self.assertIsNone(self.serve(ok_reply(200, idempotent_replay=False)).ack(make_event()))

    def test_refused_without_a_usable_ack(self) -> None:
        cases = {
            "durable_ack false": {"durable_ack": False},
            "ok false": {"ok": False},
            "status not durably_persisted": {"status": "pending"},
            "ack_id malformed": {"ack_id": "ack-XYZ"},
            "ack_id uppercase": {"ack_id": "ack-" + "B" * 32},
            "persisted_at wrong format": {"persisted_at_utc": "2026-12-18 12:00:01"},
            "event_id mismatch": {"event_id": "evt-" + "f" * 32},
            "payload_sha256 mismatch": {"payload_sha256": "0" * 64},
            "payload_sha256 missing": {"payload_sha256": None},
            "idempotent_replay not bool": {"idempotent_replay": "yes"},
        }
        for name, overrides in cases.items():
            with self.subTest(name):
                self.stub = StubAudit(ok_reply(201, **overrides))
                self.assertIsNone(client_for(self.stub.url).ack(make_event()))
                self.stub.close()
                self.stub = None

    def test_ack_body_that_is_a_list_or_has_duplicate_keys_is_refused(self) -> None:
        self.assertIsNone(self.serve(lambda raw, e: (201, b"[1,2]")).ack(make_event()))
        self.stub.close()
        dup = b'{"ok": true, "ok": true, "durable_ack": true}'
        self.stub = StubAudit(lambda raw, e: (201, dup))
        self.assertIsNone(client_for(self.stub.url).ack(make_event()))

    def test_refused_on_error_status_non_json_or_oversized_ack(self) -> None:
        cases = {
            "http 500": (500, b'{"ok": false}'),
            "http 403": (403, b'{"ok": false}'),
            "http 202": (202, json.dumps({"ok": True}).encode()),
            "not json": (201, b"<html>"),
            "oversized": (201, b"x" * (16 * 1024 + 10)),
        }
        for name, reply in cases.items():
            with self.subTest(name):
                self.stub = StubAudit(lambda raw, e, r=reply: r)
                self.assertIsNone(client_for(self.stub.url).ack(make_event()))
                self.stub.close()
                self.stub = None

    def test_redirects_are_never_followed(self) -> None:
        # The stub answers 307 with a Location header; the client must refuse, not follow it.
        self.stub = StubAudit(lambda raw, e: (307, b"{}"))
        self.assertIsNone(client_for(self.stub.url).ack(make_event()))
        self.assertEqual(len(self.stub.received), 1)  # exactly one request: no retry, no redirect

    def test_refused_when_unreachable(self) -> None:
        self.assertIsNone(client_for(closed_url()).ack(make_event()))

    def test_refused_on_timeout(self) -> None:
        def slow(raw, e):
            time.sleep(1.5)
            return 201, json.dumps(good_ack(e)).encode()
        self.stub = StubAudit(slow)
        client = AuditClient(self.stub.url, TOKEN, allow_plain_http=True, timeout=0.2)
        self.assertIsNone(client.ack(make_event()))

    def test_event_without_valid_event_id_is_refused_without_sending(self) -> None:
        self.stub = StubAudit(ok_reply(201))
        client = client_for(self.stub.url)
        for bad in ({"no": "event_id"}, {"event_id": "ev-1"}, {"event_id": 7}):
            with self.subTest(bad=bad):
                self.assertIsNone(client.ack(bad))
        self.assertEqual(self.stub.received, [])

    def test_non_canonical_event_is_refused_without_sending(self) -> None:
        self.stub = StubAudit(ok_reply(201))
        event = make_event()
        event["metadata"]["nan"] = float("nan")  # not allowed by the canonical form
        self.assertIsNone(client_for(self.stub.url).ack(event))
        self.assertEqual(self.stub.received, [])

    def test_canonical_bytes_are_the_hashed_bytes(self) -> None:
        event = make_event()
        self.assertEqual(canonical_sha256(event),
                         __import__("hashlib").sha256(canonical_bytes(event)).hexdigest())


class TransportConfigTests(unittest.TestCase):
    def test_plain_http_is_refused_without_test_permission(self) -> None:
        with self.assertRaises(ValueError):
            AuditClient("http://127.0.0.1:9", TOKEN)
        with self.assertRaises(ValueError):
            AuditClient("file:///etc/passwd", TOKEN, allow_plain_http=True)

    def test_https_is_accepted_and_the_path_is_audit_events(self) -> None:
        client = AuditClient("https://audit.example.invalid/", TOKEN)
        self.assertEqual(client.url, "https://audit.example.invalid/audit/events")


if __name__ == "__main__":
    unittest.main()
