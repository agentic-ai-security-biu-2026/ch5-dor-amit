"""Invariant: the restart pre-forward timeout budget (Part 3, fix/restart-preforward-timeout-budget).

Reads every timeout from the REAL loaded configuration (not from copied constants), so it fails on any build
that still has the old values (consume 5.0 == inner Approval->Audit 5.0; worst case 25s).

Hops on the restart path, in order (worst case, sequential):
  ACK #1  Policy -> Audit (restart_authorization_intent)           restart_audit client
  consume Policy -> Approval (POST /approvals/<id>/consume)        approval client
          Approval -> Audit inside the consume (its ACK)           approval audit client (nested in consume)
  ACK #2  Policy -> Audit receipt lookup                           receipts client
  forward Policy -> MCP gateway (restart only)                     RESTART_FORWARD_TIMEOUT_SECONDS

Rules checked:
  1. every outer timeout is strictly greater than its inner timeout plus a margin (consume > inner Audit);
  2. the worst case (ACK #1 + consume + ACK #2 + forward) is under the Nginx sidecar's /tools/call
     proxy_read_timeout (parsed from infra/egress/policy-tls-nginx.conf, read-only), minus a margin;
  3. the sidecar timeout is under the Harness per-tool budget (BudgetConfig default).
"""
import secrets
import tempfile
import unittest
from pathlib import Path

from watchtower.agent.state import BudgetConfig
from watchtower.approval.server import load_config as load_approval
from watchtower.policy import restart as restart_path
from watchtower.policy import server as policy_server
from watchtower.policy.server import load_config as load_policy

REPO = Path(__file__).resolve().parents[2]
SIDECAR_CONF = REPO / "infra" / "egress" / "policy-tls-nginx.conf"
MARGIN_SECONDS = 0.5      # rule 1: minimum headroom of an outer timeout over its inner timeout
TOTAL_MARGIN_SECONDS = 1.0  # rule 2: headroom of the worst case under the sidecar


def _tokens() -> dict:
    return {"WATCHTOWER_TOKEN_HARNESS": secrets.token_hex(32),
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": secrets.token_hex(32),
            "WATCHTOWER_TOKEN_MCP_GATEWAY": secrets.token_hex(32),
            "WATCHTOWER_TOKEN_TOOL_BACKEND": secrets.token_hex(32),
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": secrets.token_hex(32),
            "WATCHTOWER_TOKEN_ONCALL_ENGINEER": secrets.token_hex(32)}


def sidecar_policy_read_timeout() -> float:
    """proxy_read_timeout of the Nginx block that proxies /tools/call to Policy."""
    text = SIDECAR_CONF.read_text(encoding="utf-8")
    anchor = text.index("proxy_pass http://172.28.11.10:8093/tools/call;")
    tail = text[anchor:]
    value = tail[tail.index("proxy_read_timeout"):].split(";", 1)[0]
    return float(value.split()[-1].rstrip("s"))


class RestartTimeoutBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        env = {**_tokens(), "POLICY_STATE_DB": str(root / "policy.sqlite3"),
               "POLICY_AUDIT_URL": "https://audit.example.test:8443", "APPROVAL_URL": "https://approval.example.test:8094",
               "GATEWAY_URL": "https://gateway.example.test:8091"}
        self.policy_cfg = load_policy(env)
        approval_env = {**_tokens(), "APPROVAL_DB": str(root / "approvals.sqlite3"),
                        "APPROVAL_AUDIT_URL": "https://audit.example.test:8443"}
        self.approval_cfg = load_approval(approval_env)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def budget(self) -> dict:
        cfg = self.policy_cfg
        restart_audit = cfg.get("restart_audit") or cfg["audit"]  # the client restart.py uses for ACK #1
        return {
            "ack1": restart_audit.timeout,
            "consume": cfg["approval"].timeout,
            "inner_audit": self.approval_cfg["audit"].timeout,  # Approval -> Audit inside the consume
            "ack2": cfg["receipts"].timeout,
            "forward": restart_path.RESTART_FORWARD_TIMEOUT_SECONDS,  # the restart-only forward (make_handler)
            "sidecar": sidecar_policy_read_timeout(),
            "harness": BudgetConfig().per_tool_timeout_seconds,
        }

    def test_rule1_consume_is_strictly_greater_than_its_inner_audit_call_plus_margin(self) -> None:
        b = self.budget()
        self.assertGreaterEqual(b["consume"] - b["inner_audit"], MARGIN_SECONDS,
                                f"consume {b['consume']}s must exceed inner Audit {b['inner_audit']}s by "
                                f">= {MARGIN_SECONDS}s, or Policy can give up while Approval still consumes")

    def test_rule2_worst_case_pre_forward_plus_forward_fits_under_the_sidecar(self) -> None:
        b = self.budget()
        worst = b["ack1"] + b["consume"] + b["ack2"] + b["forward"]
        self.assertLessEqual(worst, b["sidecar"] - TOTAL_MARGIN_SECONDS,
                             f"worst case {worst}s must be <= sidecar {b['sidecar']}s - {TOTAL_MARGIN_SECONDS}s")

    def test_rule3_sidecar_is_under_the_harness_per_tool_budget(self) -> None:
        b = self.budget()
        self.assertLess(b["sidecar"], b["harness"])

    def test_restart_forward_timeout_is_restart_only_and_not_the_gateway_default(self) -> None:
        # The gateway default stays for every other tool; the restart budget is a separate, named constant.
        self.assertEqual(policy_server.GATEWAY_TIMEOUT_SECONDS, 10)
        self.assertEqual(restart_path.RESTART_FORWARD_TIMEOUT_SECONDS, 6.0)
        self.assertLess(restart_path.RESTART_FORWARD_TIMEOUT_SECONDS, policy_server.GATEWAY_TIMEOUT_SECONDS)


if __name__ == "__main__":
    unittest.main()
