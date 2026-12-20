"""Grounds the 6.0s restart-only forward budget in a measurement, not an assumption.

Measures the Tool Backend's restart_service stub (a disabled refusal that never touches state) two ways:
  - in-process: watchtower.tools.backend.execute(), 50 calls;
  - loopback HTTP: POST /execute on a real Tool Backend server, 50 calls, after 5 warmups.
The assertion is that the slowest call is under 1.0s (6x headroom under the 6.0s budget). Numbers are printed.
Also checks the stub's reply is the fail-closed refusal (ok=false, tool_disabled), so the timing is of the real stub.
"""
import json
import secrets
import statistics
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from watchtower.simulation.service import SimulationState
from watchtower.tools import backend
from watchtower.tools.server import create_server, load_config

MCP = secrets.token_hex(32)
N = 50
WARMUP = 5
MAX_ALLOWED_SECONDS = 1.0  # 6x headroom under the 6.0s restart-only forward budget
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": "inc-" + "a" * 12,
        "evidence_ref": "e" * 32}


def _stats(samples: list[float]) -> str:
    ordered = sorted(samples)
    p99 = ordered[min(len(ordered) - 1, int(round(0.99 * (len(ordered) - 1))))]
    return (f"n={len(samples)} min={ordered[0] * 1000:.2f}ms p50={statistics.median(ordered) * 1000:.2f}ms "
            f"p99={p99 * 1000:.2f}ms max={ordered[-1] * 1000:.2f}ms")


class RestartStubLatencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = SimulationState(Path(self._tmp.name) / "state.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_in_process_restart_stub_is_fast_and_refuses(self) -> None:
        samples = []
        for _ in range(N):
            t0 = time.perf_counter()
            status, envelope = backend.execute({"tool": "restart_service", "args": ARGS}, self.state)
            samples.append(time.perf_counter() - t0)
            self.assertFalse(envelope["ok"])
            self.assertEqual(envelope["error"]["code"], "tool_disabled")
        print(f"\n[latency] in-process restart_service stub: {_stats(samples)}")
        self.assertLess(max(samples), MAX_ALLOWED_SECONDS)

    def test_loopback_http_restart_stub_is_fast_and_refuses(self) -> None:
        cfg = load_config({"WATCHTOWER_TOKEN_MCP_GATEWAY": MCP, "WATCHTOWER_TOKEN_TOOL_BACKEND": secrets.token_hex(32)})
        srv = create_server(cfg, self.state, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/execute"
        body = json.dumps({"tool": "restart_service", "args": ARGS}).encode()

        def call() -> dict:
            req = urllib.request.Request(url, data=body, method="POST", headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {MCP}",
                "X-Watchtower-Call-Id": "call-latency", "X-Watchtower-Incident-Id": ARGS["incident_id"]})
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as err:
                return json.loads(err.read())

        try:
            for _ in range(WARMUP):
                call()
            samples = []
            for _ in range(N):
                t0 = time.perf_counter()
                envelope = call()
                samples.append(time.perf_counter() - t0)
                self.assertFalse(envelope["ok"])
                self.assertEqual(envelope["error"]["code"], "tool_disabled")
        finally:
            srv.shutdown()
            srv.server_close()
        print(f"\n[latency] loopback HTTP restart_service stub: {_stats(samples)}")
        self.assertLess(max(samples), MAX_ALLOWED_SECONDS)


if __name__ == "__main__":
    unittest.main()
