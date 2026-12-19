"""Configuration invariant tests for WP8-A4f relay timeouts, Nginx routes, and restart gate."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from watchtower.agent import audit_relay_sink
from watchtower.policy import audit_relay
from watchtower.policy import restart as restart_path

NGINX_CONF = Path("infra/egress/policy-tls-nginx.conf")


def _location_block(text: str, exact_path: str) -> str:
    match = re.search(rf"location\s*=\s*{re.escape(exact_path)}\s*\{{", text)
    if match is None:
        raise AssertionError(f"Missing exact-match location block for {exact_path}")
    start = match.end()
    depth = 1
    for idx in range(start, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[start:idx]
    raise AssertionError(f"Unclosed location block for {exact_path}")


def _extract_seconds(block: str, directive: str) -> float:
    match = re.search(rf"\b{re.escape(directive)}\s+(\d+(?:\.\d+)?)s\s*;", block)
    if match is None:
        raise AssertionError(f"Missing {directive} in location block")
    return float(match.group(1))


class RelayTimeoutAndNginxInvariantTests(unittest.TestCase):
    def test_timeout_budget_ordering_and_separate_shutdown_deadline(self) -> None:
        conf = NGINX_CONF.read_text(encoding="utf-8")
        relay_block = _location_block(conf, "/internal/audit-reports")

        policy_to_audit = audit_relay.PROVISIONAL_AUDIT_TIMEOUT_SECONDS
        nginx_read = _extract_seconds(relay_block, "proxy_read_timeout")
        harness_http = audit_relay_sink.PROVISIONAL_RELAY_TIMEOUT_SECONDS
        flush_deadline = audit_relay_sink.DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS

        self.assertGreater(policy_to_audit, 0.0)
        self.assertLess(policy_to_audit, nginx_read)
        self.assertLess(nginx_read, harness_http)
        self.assertGreater(flush_deadline, 0.0)
        self.assertNotEqual(flush_deadline, harness_http)

    def test_nginx_routes_exact_match_post_only_and_fixed_upstream(self) -> None:
        conf = NGINX_CONF.read_text(encoding="utf-8")
        tools_block = _location_block(conf, "/tools/call")
        relay_block = _location_block(conf, "/internal/audit-reports")

        # Exact-match /tools/call preserved
        self.assertIn("limit_except POST", tools_block)
        self.assertIn("proxy_pass http://172.28.11.10:8093/tools/call;", tools_block)
        self.assertEqual(_extract_seconds(tools_block, "proxy_read_timeout"), 12.0)

        # Exact-match /internal/audit-reports POST-only, 8k cap, fixed upstream
        self.assertIn("limit_except POST", relay_block)
        self.assertIn("client_max_body_size 8k;", relay_block)
        self.assertIn("proxy_pass http://172.28.11.10:8093/internal/audit-reports;", relay_block)
        self.assertEqual(_extract_seconds(relay_block, "proxy_read_timeout"), 5.0)

        # Only those two routes are exposed; fallback returns 404
        exact_locations = re.findall(r"location\s*=\s*(\S+)\s*\{", conf)
        self.assertEqual(
            set(exact_locations),
            {"/_policy_upstream_error.json", "/tools/call", "/internal/audit-reports"},
        )
        self.assertIn("return 404", conf)

    def test_restart_path_remains_disabled(self) -> None:
        self.assertFalse(restart_path.RESTART_PATH_ENABLED)


if __name__ == "__main__":
    unittest.main()
