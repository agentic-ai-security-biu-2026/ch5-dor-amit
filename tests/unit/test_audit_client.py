"""Unit: the real Audit ACK client fails closed in every case except a matching durable ACK.

A stub HTTP server stands in for the Audit Service. It is test-only and is not reachable from
configuration. The client under test is the real AuditClient.
"""
import json
import secrets
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.approval.audit_client import AuditClient, canonical_sha256

EVENT = {"event": "approval_consume", "event_id": "ev-1", "approval_id": "apr-" + "a" * 32,
         "incident_id": "inc-1", "time": "2026-12-17T12:00:00Z"}
TOKEN = secrets.token_hex(32)


def good_ack(event: dict) -> dict:
    return {"durable": True, "event_id": event["event_id"], "event_sha256": canonical_sha256(event)}


class StubAudit:
    """Test-only stand-in for the Audit Service. Records what it received."""

    def __init__(self, reply) -> None:
        self.reply = reply  # callable(event) -> (status, bytes)
        self.received: list[tuple[str, dict]] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                event = json.loads(self.rfile.read(length))
                stub.received.append((self.headers.get("Authorization", ""), event))
                status, raw = stub.reply(event)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionError):
                    pass  # the client gave up (timeout test); not an error for the stub

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def closed_url() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


class AuditClientTests(unittest.TestCase):
    def stub(self, reply) -> StubAudit:
        stub = StubAudit(reply)
        self.addCleanup(stub.close)
        return stub

    def test_matching_durable_ack_is_accepted_and_token_is_sent(self) -> None:
        stub = self.stub(lambda ev: (201, json.dumps(good_ack(ev)).encode()))
        self.assertTrue(AuditClient(stub.url, TOKEN).ack(EVENT))
        auth, sent = stub.received[0]
        self.assertEqual(auth, f"Bearer {TOKEN}")
        self.assertEqual(sent, EVENT)

    def test_refused_without_a_usable_ack(self) -> None:
        cases = {
            "not durable": lambda ev: {**good_ack(ev), "durable": False},
            "durable is not a boolean true": lambda ev: {**good_ack(ev), "durable": "yes"},
            "event_id mismatch": lambda ev: {**good_ack(ev), "event_id": "other"},
            "digest mismatch": lambda ev: {**good_ack(ev), "event_sha256": "0" * 64},
            "digest missing": lambda ev: {"durable": True, "event_id": ev["event_id"]},
            "ack is a list": lambda ev: [good_ack(ev)],
        }
        for name, build in cases.items():
            with self.subTest(name):
                stub = self.stub(lambda ev, b=build: (200, json.dumps(b(ev)).encode()))
                self.assertFalse(AuditClient(stub.url, TOKEN).ack(EVENT))

    def test_refused_on_error_status_non_json_or_oversized_ack(self) -> None:
        cases = {
            "http 500": lambda ev: (500, b"{}"),
            "http 403": lambda ev: (403, b"{}"),
            "not json": lambda ev: (200, b"durable"),
            "oversized": lambda ev: (200, b"{" + b" " * (17 * 1024) + b"}"),
        }
        for name, reply in cases.items():
            with self.subTest(name):
                stub = self.stub(reply)
                self.assertFalse(AuditClient(stub.url, TOKEN).ack(EVENT))

    def test_refused_when_unreachable(self) -> None:
        self.assertFalse(AuditClient(closed_url(), TOKEN).ack(EVENT))

    def test_refused_on_timeout(self) -> None:
        def slow(ev):
            time.sleep(1.0)
            return 200, json.dumps(good_ack(ev)).encode()

        stub = self.stub(slow)
        self.assertFalse(AuditClient(stub.url, TOKEN, timeout=0.2).ack(EVENT))

    def test_event_without_event_id_is_refused_without_sending(self) -> None:
        stub = self.stub(lambda ev: (200, b"{}"))
        self.assertFalse(AuditClient(stub.url, TOKEN).ack({"event": "x"}))
        self.assertEqual(stub.received, [])

    def test_never_raises_on_bad_configuration_of_the_event(self) -> None:
        client = AuditClient(closed_url(), TOKEN)
        self.assertFalse(client.ack({"event_id": 7}))

    def test_constructor_rejects_non_http_urls(self) -> None:
        with self.assertRaises(ValueError):
            AuditClient("file:///etc/passwd", TOKEN)
        with self.assertRaises(ValueError):
            AuditClient("ftp://audit", TOKEN)


if __name__ == "__main__":
    unittest.main()
