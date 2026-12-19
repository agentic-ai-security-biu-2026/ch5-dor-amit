"""Unit: Policy's ACK #2 receipt lookup client (watchtower/policy/receipt_client.py). Loopback stub server only.

Negative and boundary cases: malformed or hostile event_id values (never sent on the wire), non-200 statuses,
redirects, non-JSON and duplicate-key bodies, oversized bodies, unreachable audit, and the HTTPS requirement.
"""
import json
import secrets
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.policy.receipt_client import MAX_RECEIPT_BYTES, ReceiptClient, valid_event_id

EVT = "evt-" + "a" * 32
TOKEN = secrets.token_hex(32)


class Stub:
    """A loopback audit stub. Each test sets the reply; every request is recorded."""

    def __init__(self) -> None:
        self.status = 200
        self.body = b"{}"
        self.headers: dict[str, str] = {}
        self.requests: list[tuple[str, str | None]] = []

    def start(self):
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                stub.requests.append((self.path, self.headers.get("Authorization")))
                self.send_response(stub.status)
                for k, v in stub.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(stub.body)))
                self.end_headers()
                self.wfile.write(stub.body)

            def log_message(self, *args) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.server = server
        return f"http://127.0.0.1:{server.server_address[1]}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ReceiptClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = Stub()
        self.url = self.stub.start()
        self.client = ReceiptClient(self.url, TOKEN, allow_plain_http=True, timeout=2.0)

    def tearDown(self) -> None:
        self.stub.stop()

    def receipt(self) -> dict:
        return {"ok": True, "durable_ack": True, "status": "durably_persisted", "event_id": EVT}

    # --- event_id validation: untrusted input, never sent --------------------------------------

    def test_malformed_event_ids_are_refused_before_any_request(self) -> None:
        bad = [
            None, 5, "", "evt-", "evt-" + "a" * 31, "evt-" + "a" * 33, "evt-" + "A" * 32,
            "evt-" + "a" * 32 + "\n", " evt-" + "a" * 32, "evt-" + "a" * 32 + "/..",
            "../" + EVT, "evt-../../admin", "evt-" + "g" * 32, EVT + "?x=1",
        ]
        self.stub.body = json.dumps(self.receipt()).encode()
        for value in bad:
            with self.subTest(value=value):
                self.assertIsNone(self.client.get(value))
        self.assertEqual(self.stub.requests, [])
        self.assertTrue(valid_event_id(EVT))
        self.assertFalse(valid_event_id(EVT + "\n"))

    # --- success -----------------------------------------------------------------------------

    def test_a_valid_lookup_sends_the_policy_token_to_the_receipt_path(self) -> None:
        self.stub.body = json.dumps(self.receipt()).encode()
        body = self.client.get(EVT)
        self.assertEqual(body, self.receipt())
        self.assertEqual(self.stub.requests, [(f"/audit/receipts/{EVT}", f"Bearer {TOKEN}")])

    # --- failures return None (fail closed) -------------------------------------------------------

    def test_non_200_statuses_return_none(self) -> None:
        for status in (202, 401, 403, 404, 409, 500, 503):
            with self.subTest(status=status):
                self.stub.status = status
                self.stub.body = json.dumps(self.receipt()).encode()
                self.assertIsNone(self.client.get(EVT))

    def test_redirects_are_not_followed(self) -> None:
        self.stub.status = 307
        self.stub.headers = {"Location": self.url + "/elsewhere"}
        self.assertIsNone(self.client.get(EVT))
        self.assertEqual(len(self.stub.requests), 1)  # the redirect target was never requested

    def test_non_json_and_non_object_bodies_return_none(self) -> None:
        for body in (b"not json", b"[1,2]", b'"text"', b""):
            with self.subTest(body=body):
                self.stub.body = body
                self.assertIsNone(self.client.get(EVT))

    def test_duplicate_keys_are_rejected(self) -> None:
        self.stub.body = b'{"ok": true, "ok": false}'
        self.assertIsNone(self.client.get(EVT))

    def test_an_oversized_receipt_is_rejected(self) -> None:
        self.stub.body = b'{"x": "' + b"a" * (MAX_RECEIPT_BYTES + 10) + b'"}'
        self.assertIsNone(self.client.get(EVT))

    def test_unreachable_audit_returns_none(self) -> None:
        self.stub.stop()
        self.assertIsNone(self.client.get(EVT))
        self.stub = Stub()  # keep tearDown valid
        self.url = self.stub.start()

    # --- transport requirements ----------------------------------------------------------------------

    def test_plain_http_is_refused_outside_an_isolated_test_run(self) -> None:
        with self.assertRaises(ValueError):
            ReceiptClient("http://audit.example:8443", TOKEN)

    def test_https_is_accepted_as_the_normal_transport(self) -> None:
        client = ReceiptClient("https://audit.example:8443", TOKEN)
        self.assertEqual(client.base, "https://audit.example:8443")


if __name__ == "__main__":
    unittest.main()
