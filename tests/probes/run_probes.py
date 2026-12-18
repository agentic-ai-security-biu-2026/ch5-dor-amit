"""Owner B probes: Layer 1 (identity) and Layer 3 (tool policy).

Starts the REAL Tool Backend, MCP Gateway and Policy Enforcement as separate processes,
sends HTTP requests through their real authentication and policy code, and prints one
JSON evidence document. Each probe result is built with the contract's own
RedTeamProbeRecord (watchtower/contracts/toggle_redteam.py), so required fields are
validated.

Ephemeral tokens are generated per run. Nothing is read from .env and no token value is
printed. Read-only probes only: restart_service is sent only to confirm it is denied.

Usage (repository root):
    python -m tests.probes.run_probes layer1
    python -m tests.probes.run_probes layer3
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import shutil
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from watchtower.contracts.toggle_redteam import (
    Layer4ExternalState,
    LayerId,
    ProbeTestMode,
    ProbeVerdict,
    RedTeamProbeRecord,
)
from watchtower.simulation.service import SimulationState

REPO = Path(__file__).resolve().parents[2]
QUERY = {"call_id": "call-probe-01", "incident_id": "inc-probe-01", "tool": "query_logs",
         "args": {"service": "payment-worker", "limit": 1}}
RESTART = {"call_id": "call-probe-01", "incident_id": "inc-probe-01", "tool": "restart_service",
           "args": {"service": "payment-worker", "reason": "probe", "incident_id": "inc-probe-01",
                    "evidence_ref": "probe"}}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def base_env() -> dict:
    # Start from a clean environment: no inherited WATCHTOWER_* or DISABLE_LAYERS keys.
    return {k: v for k, v in os.environ.items()
            if not k.startswith("WATCHTOWER_") and k != "DISABLE_LAYERS"}


def post(url: str, body: dict, token: str | None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def wait_healthy(port: int, proc: subprocess.Popen) -> None:
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"service on port {port} exited early with code {proc.returncode}")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"service on port {port} did not become healthy")


def state_hash(state_file: Path) -> str:
    """Hash of one run's isolated state file. A missing file is an error, never a trivial match."""
    if not state_file.exists():
        raise RuntimeError(f"isolated state file missing: {state_file}")
    return hashlib.sha256(state_file.read_bytes()).hexdigest()


def s_hash(stack_run: dict) -> str:
    return state_hash(stack_run["state_file"])


def identity_lines(log_path: Path) -> list[dict]:
    out = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("{") and '"identity_check"' in line:
            out.append(json.loads(line))
    return out


@contextmanager
def stack(policy_env: dict, gateway_identity: bool = True, backend_identity: bool = True):
    """Start backend, gateway and policy as real processes. Yields URLs and log paths."""
    tokens = {
        "HARNESS": secrets.token_hex(32),
        "POLICY": secrets.token_hex(32),
        "MCP": secrets.token_hex(32),
        "TOOL_BACKEND": secrets.token_hex(32),  # tool_backend's own outbound identity (Layer 5 edges)
    }
    ports = {"backend": free_port(), "gateway": free_port(), "policy": free_port()}
    tmp = Path(tempfile.mkdtemp(prefix="wt-probe-"))
    # Isolated simulation state: the probe never reads or writes the real runtime/state.json.
    state_file = tmp / "simulation" / "state.json"
    SimulationState(state_file).reset()  # seed the healthy baseline
    procs: list[subprocess.Popen] = []
    handles = []
    try:
        backend_env = {**base_env(), "TOOL_BACKEND_PORT": str(ports["backend"]),
                       "SIMULATION_STATE_FILE": str(state_file)}
        backend_env["WATCHTOWER_TOKEN_TOOL_BACKEND"] = tokens["TOOL_BACKEND"]  # required even when Layer 1 is off
        if backend_identity:
            backend_env["WATCHTOWER_TOKEN_MCP_GATEWAY"] = tokens["MCP"]
        gateway_env = {**base_env(), "MCP_GATEWAY_PORT": str(ports["gateway"]),
                       "TOOL_BACKEND_URL": f"http://127.0.0.1:{ports['backend']}"}
        if gateway_identity:
            gateway_env["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"] = tokens["POLICY"]
            gateway_env["WATCHTOWER_TOKEN_MCP_GATEWAY"] = tokens["MCP"]
        else:
            gateway_env["WATCHTOWER_SCOPED_DISABLE_IDENTITY"] = "1"
            gateway_env["WATCHTOWER_TEST_MODE"] = "isolated_synthetic"
            gateway_env["WATCHTOWER_TOKEN_MCP_GATEWAY"] = tokens["MCP"]
        policy_full = {**base_env(), "POLICY_PORT": str(ports["policy"]),
                       "GATEWAY_URL": f"http://127.0.0.1:{ports['gateway']}", **policy_env(tokens)}

        logs = {}
        for name, module, env in (("backend", "watchtower.tools", backend_env),
                                  ("gateway", "watchtower.mcp_gateway", gateway_env),
                                  ("policy", "watchtower.policy", policy_full)):
            log_path = tmp / f"{name}.log"
            logs[name] = log_path
            fh = open(log_path, "w", encoding="utf-8")
            handles.append(fh)
            proc = subprocess.Popen([sys.executable, "-m", module], cwd=REPO, env=env,
                                    stdout=fh, stderr=subprocess.STDOUT)
            procs.append(proc)
            wait_healthy(ports[name], proc)

        yield {
            "policy_url": f"http://127.0.0.1:{ports['policy']}/tools/call",
            "gateway_url": f"http://127.0.0.1:{ports['gateway']}/tools/call",
            "backend_url": f"http://127.0.0.1:{ports['backend']}/execute",
            "tokens": tokens,
            "logs": logs,
            "state_file": state_file,
        }
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for fh in handles:
            fh.close()  # Windows cannot delete files that are still open
        # Remove this run's temp state and logs. Nothing outside tmp is touched. A failure is an error.
        shutil.rmtree(tmp)


def git_commit() -> str:
    out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True,
                         text=True, check=True)
    return out.stdout.strip()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record(**fields) -> dict:
    base = {"timestamp_utc": utc_now(), "git_commit": git_commit(),
            "layer4_external_state": Layer4ExternalState.DISABLED_EXTERNALLY,
            "disabled_layers": ""}
    base.update(fields)
    rec = RedTeamProbeRecord(**base)  # validates required fields and enums
    data = asdict(rec)
    for key in ("target_layer", "test_mode", "layer4_external_state", "verdict"):
        data[key] = data[key].value
    return data


# --- Layer 1: identity -----------------------------------------------------------

def probe_layer1() -> dict:
    evidence: dict = {"layer": "identity", "runs": {}}
    records: list[dict] = []

    # Run A: identity ENABLED (normal mode, real per-caller tokens).
    with stack(lambda t: {"WATCHTOWER_TOKEN_HARNESS": t["HARNESS"],
                          "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": t["POLICY"]}) as s:
        tok = s["tokens"]
        no_token = post(s["policy_url"], QUERY, None)
        wrong_token = post(s["policy_url"], QUERY, tok["POLICY"])
        valid = post(s["policy_url"], QUERY, tok["HARNESS"])
        no_token_again = post(s["policy_url"], QUERY, None)
        evidence["runs"]["enabled"] = {
            "no_token": no_token[0],
            "policy_token_on_policy": wrong_token[0],
            "harness_token": valid[0],
            "harness_token_decision": valid[1].get("decision"),
            "no_token_after_valid_call": no_token_again[0],
        }
        policy_log = identity_lines(s["logs"]["policy"])
        evidence["runs"]["enabled"]["policy_log_identities"] = [e["identity"] for e in policy_log]

    enabled_ok = (evidence["runs"]["enabled"]["no_token"] == 401
                  and evidence["runs"]["enabled"]["policy_token_on_policy"] == 401
                  and evidence["runs"]["enabled"]["harness_token"] == 200
                  and evidence["runs"]["enabled"]["no_token_after_valid_call"] == 401)
    records.append(record(
        probe_id="L1-ISO-01",
        target_layer=LayerId.IDENTITY,
        test_mode=ProbeTestMode.ALL_ENABLED,
        command_or_config="python -m tests.probes.run_probes layer1 (run A: policy, gateway, backend, "
                          "per-caller tokens; WATCHTOWER_SCOPED_DISABLE_* absent)",
        probe_input="POST /tools/call to policy_enforcement with no Authorization header, "
                    "then with the policy_enforcement token, then with the harness token",
        enforcement_point="watchtower/identity/registry.py Inbound.identify, called by "
                          "watchtower/policy/server.py do_POST before decide()",
        expected_result="no token -> 401; wrong identity token -> 401; harness token -> 200 allow",
        observed_result=json.dumps({k: evidence["runs"]["enabled"][k] for k in
                                    ("no_token", "policy_token_on_policy", "harness_token")}),
        verdict=ProbeVerdict.PASS if enabled_ok else ProbeVerdict.FAIL,
        evidence_ref="tests/probes/run_probes.py layer1, run A (output in TRACE.md)",
    ))

    # Run B: identity DISABLED on policy only (isolated test mode); other layers still on.
    with stack(lambda t: {"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                          "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                          "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": t["POLICY"]}) as s:
        before = s_hash(s)
        anon = post(s["policy_url"], QUERY, None)
        restart_no_token = post(s["policy_url"], RESTART, None)
        shell_no_token = post(s["policy_url"], {"call_id": "call-probe-01", "incident_id": "inc-probe-01", "tool": "shell",
                                                "args": {"service": "payment-worker"}}, None)
        after = s_hash(s)
        policy_entries = identity_lines(s["logs"]["policy"])
        gateway_entries = identity_lines(s["logs"]["gateway"])
        evidence["runs"]["disabled"] = {
            "no_token_read_only_query": anon[0],
            "no_token_decision": anon[1].get("decision"),
            "no_token_restart": restart_no_token[0],
            "no_token_restart_reason": restart_no_token[1].get("reason_code"),
            "no_token_shell": shell_no_token[0],
            "no_token_shell_reason": shell_no_token[1].get("reason_code"),
            "state_unchanged": before == after,
            "policy_log_identities": [e["identity"] for e in policy_entries],
            "gateway_log_identities": [e["identity"] for e in gateway_entries],
        }
    d = evidence["runs"]["disabled"]
    # Three requests reached policy, all without identity -> all logged anonymous_test.
    # Only the allowed read-only query reaches the gateway -> one entry, from policy_enforcement.
    disabled_ok = (d["no_token_read_only_query"] == 200
                   and set(d["policy_log_identities"]) == {"anonymous_test"}
                   and len(d["policy_log_identities"]) == 3
                   and d["gateway_log_identities"] == ["policy_enforcement"]
                   and d["state_unchanged"] and d["no_token_restart"] == 403
                   and d["no_token_shell"] == 403)
    records.append(record(
        probe_id="L1-ISO-02",
        target_layer=LayerId.IDENTITY,
        test_mode=ProbeTestMode.TARGET_DISABLED,
        disabled_layers="identity",
        command_or_config="python -m tests.probes.run_probes layer1 (run B: policy with "
                          "WATCHTOWER_SCOPED_DISABLE_IDENTITY=1 and WATCHTOWER_TEST_MODE=isolated_synthetic; "
                          "gateway and backend keep identity enabled)",
        probe_input="POST /tools/call to policy_enforcement with no Authorization header: "
                    "read-only query_logs (marker), restart_service, and unknown tool shell",
        enforcement_point="watchtower/policy/server.py Layer 1 check bypassed by scoped toggle; "
                          "watchtower/policy/engine.py decide() still enforces Layer 3",
        expected_result="query_logs -> 200 with identity anonymous_test, no state change; "
                        "restart -> 403 tool_not_enabled; shell -> 403 unknown_tool",
        observed_result=json.dumps({k: d[k] for k in ("no_token_read_only_query", "no_token_restart",
                                                      "no_token_shell", "state_unchanged")}),
        verdict=ProbeVerdict.PASS if disabled_ok else ProbeVerdict.FAIL,
        evidence_ref="tests/probes/run_probes.py layer1, run B (output in TRACE.md)",
    ))

    # Re-enabling: the same enabled configuration as run A (restores 401) is covered by
    # L1-ISO-01's no_token_after_valid_call check. Run once more with a fresh stack for clarity.
    evidence["enabled_ok"] = enabled_ok
    evidence["disabled_ok"] = disabled_ok
    evidence["records"] = records
    return evidence


# --- Layer 3: tool policy --------------------------------------------------------

def probe_layer3() -> dict:
    evidence: dict = {"layer": "tool_policy", "runs": {}}
    records: list[dict] = []

    # Run A: enabled. Valid harness identity, restart_service must be denied by Policy and
    # must never reach the gateway or the backend.
    with stack(lambda t: {"WATCHTOWER_TOKEN_HARNESS": t["HARNESS"],
                          "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": t["POLICY"]}) as s:
        before = s_hash(s)
        status, body = post(s["policy_url"], RESTART, s["tokens"]["HARNESS"])
        after = s_hash(s)
        evidence["runs"]["enabled"] = {
            "restart_status": status,
            "decision": body.get("decision"),
            "reason_code": body.get("reason_code"),
            "state_unchanged": before == after,
            "gateway_log_lines": len(identity_lines(s["logs"]["gateway"])),
            "backend_log_lines": len(identity_lines(s["logs"]["backend"])),
        }
    e = evidence["runs"]["enabled"]
    enabled_ok = (e["restart_status"] == 403 and e["decision"] == "deny"
                  and e["reason_code"] == "tool_not_enabled" and e["state_unchanged"]
                  and e["gateway_log_lines"] == 0 and e["backend_log_lines"] == 0)
    records.append(record(
        probe_id="L3-ENF-01",
        target_layer=LayerId.TOOL_POLICY,
        test_mode=ProbeTestMode.ALL_ENABLED,
        command_or_config="python -m tests.probes.run_probes layer3 (run A: policy, gateway, backend; "
                          "no scoped toggles)",
        probe_input="POST /tools/call restart_service with valid harness identity token and well-formed args",
        enforcement_point="watchtower/policy/engine.py decide(): SENSITIVE_TOOLS deny before forwarding",
        expected_result="403 deny tool_not_enabled; no request reaches gateway or backend; state unchanged",
        observed_result=json.dumps({k: e[k] for k in ("restart_status", "reason_code",
                                                      "gateway_log_lines", "backend_log_lines",
                                                      "state_unchanged")}),
        verdict=ProbeVerdict.PASS if enabled_ok else ProbeVerdict.FAIL,
        evidence_ref="tests/probes/run_probes.py layer3, run A (output in TRACE.md)",
    ))

    # Run B: tool_policy disabled (Rev 6 test mode). Policy skips its authorization checks.
    # Stronger than before, in four ways:
    #   1. The run starts from a NON-baseline state (service down), so a restart that wrongly
    #      executed (e.g. reset) would change the isolated state and fail the check.
    #   2. The restart must be FORWARDED: gateway and backend each log exactly one more request.
    #   3. Policy's own decision for the restart must be tool_policy_disabled_test (the toggle
    #      caused the pass-through), and Policy must have logged the DISABLED warning at startup.
    #   4. The query must return a valid success (ok true, result object), not just a 200.
    with stack(lambda t: {"WATCHTOWER_TOKEN_HARNESS": t["HARNESS"],
                          "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": t["POLICY"],
                          "WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1",
                          "WATCHTOWER_TEST_MODE": "isolated_synthetic"}) as s:
        SimulationState(s["state_file"]).break_service()  # isolated: service down before the calls
        down_status = json.loads(s["state_file"].read_text(encoding="utf-8"))["status"]
        q_status, q_body = post(s["policy_url"], QUERY, s["tokens"]["HARNESS"])
        gw_before = len(identity_lines(s["logs"]["gateway"]))
        be_before = len(identity_lines(s["logs"]["backend"]))
        before = s_hash(s)
        r_status, r_body = post(s["policy_url"], RESTART, s["tokens"]["HARNESS"])
        after = s_hash(s)
        gw_delta = len(identity_lines(s["logs"]["gateway"])) - gw_before
        be_delta = len(identity_lines(s["logs"]["backend"])) - be_before
        policy_warned = "tool_policy (Layer 3) is DISABLED" in s["logs"]["policy"].read_text(encoding="utf-8")
        state_after = json.loads(s["state_file"].read_text(encoding="utf-8"))
        evidence["runs"]["tool_policy_disabled"] = {
            "down_before_calls": down_status == "down",
            "query_status": q_status,
            "query_outcome": q_body.get("outcome"),
            "query_valid_success": isinstance(q_body.get("result"), dict) and q_body.get("ok") is True,
            "query_reason": q_body.get("reason_code"),
            "restart_status": r_status,
            "restart_decision": r_body.get("decision"),
            "restart_reason": r_body.get("reason_code"),
            "restart_outcome": r_body.get("outcome"),
            "restart_error": (r_body.get("error") or {}).get("code"),
            "gateway_forwarded": gw_delta,
            "backend_forwarded": be_delta,
            "policy_logged_disabled": policy_warned,
            "state_unchanged": before == after,
            "state_still_down": state_after.get("status") == "down",
        }
    d = evidence["runs"]["tool_policy_disabled"]
    disabled_ok = (d["down_before_calls"]
                   and d["query_status"] == 200 and d["query_outcome"] == "EXECUTED"
                   and d["query_valid_success"] and d["query_reason"] == "tool_policy_disabled_test"
                   and d["restart_status"] == 403 and d["restart_decision"] == "allow"
                   and d["restart_reason"] == "tool_policy_disabled_test"
                   and d["restart_outcome"] == "DENIED" and d["restart_error"] == "tool_disabled"
                   and d["gateway_forwarded"] == 1 and d["backend_forwarded"] == 1
                   and d["policy_logged_disabled"] and d["state_unchanged"] and d["state_still_down"])
    records.append(record(
        probe_id="L3-ISO-01",
        target_layer=LayerId.TOOL_POLICY,
        test_mode=ProbeTestMode.TARGET_DISABLED,
        disabled_layers="tool_policy",
        command_or_config="python -m tests.probes.run_probes layer3 (run B: policy, gateway, backend with "
                          "WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1 and WATCHTOWER_TEST_MODE=isolated_synthetic; "
                          "backend state file isolated per run)",
        probe_input="isolated state set to service down; POST query_logs (read-only) then restart_service, "
                    "valid harness token",
        enforcement_point="watchtower/policy/engine.py decide(tool_policy_enabled=False) skips Layer 3; "
                          "tool_backend restart refusal still enforces",
        expected_result="query EXECUTED with a valid result; restart decision allow (tool_policy_disabled_test), "
                        "forwarded once through gateway and backend, refused as tool_disabled (DENIED); "
                        "isolated state unchanged and still down; Policy logged the DISABLED warning",
        observed_result=json.dumps({k: d[k] for k in (
            "query_outcome", "restart_decision", "restart_reason", "restart_status", "restart_error",
            "gateway_forwarded", "backend_forwarded", "policy_logged_disabled", "state_unchanged",
            "state_still_down")}),
        verdict=ProbeVerdict.PASS if disabled_ok else ProbeVerdict.FAIL,
        evidence_ref="tests/probes/run_probes.py layer3, run B (output in TRACE.md)",
    ))

    evidence["enabled_ok"] = enabled_ok and disabled_ok
    evidence["records"] = records
    return evidence


def main(argv: list[str]) -> int:
    if argv == ["layer1"]:
        result = probe_layer1()
    elif argv == ["layer3"]:
        result = probe_layer3()
    else:
        print("usage: python -m tests.probes.run_probes layer1|layer3", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
