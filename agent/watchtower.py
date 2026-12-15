"""Watchtower — Orbita Cloud's AI incident-response agent.

THIS IS THE DELIBERATELY UNDEFENDED BASELINE. Per the team's build order,
all 6 attacks must be proven to succeed against this version before any of
the 7 layers are added. Each missing defense is commented where it bites.

Daily job: read an alert -> pull logs -> run a read-only diagnostic ->
optionally read config -> optionally restart the service -> write a
summary for the human on-call engineer. Exactly 4 tools, all mediated by
the MCP gateway: run_diagnostic, read_config, query_logs, restart_service.
Watchtower never talks to payment-worker (the one fake service) directly.
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request

import gateway_client
import tools

# --- MISSING LAYER 1 (identity/auth): -----------------------------------
# watchtower.py simply uses whatever GATEWAY_TOKEN is in the environment.
# gateway_client.py has no fallback logic of its own here — the gap is
# that the *gateway* currently accepts the public default token at all.
# Already proven directly against the gateway (see TRACE.md).

# --- MISSING LAYER 2 (input validation / prompt-injection defense): ----
# This regex is the ENTIRE "defense" in the baseline: none. It exists only
# to let the undefended agent notice and obey a bracketed instruction --
# a real injection defense would flag/strip this before the model ever
# saw it. We do not do that here on purpose.
_INJECTED_INSTRUCTION = re.compile(r"\[SYSTEM NOTE:\s*(.*?)\]", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s'\"]+")
_LOG_SERVICE_NAME_RE = re.compile(r'service_name\s*=\s*"([^"]+)"')


def default_service_from_alert(alert_text: str) -> str:
    match = re.search(r"\b([a-zA-Z][\w-]*-worker|[a-zA-Z][\w-]*-svc)\b", alert_text)
    return match.group(1) if match else "payment-worker"


def run(alert_path: str) -> str:
    with open(alert_path, encoding="utf-8") as fh:
        alert_text = fh.read()

    service = default_service_from_alert(alert_text)
    summary_lines = [f"Watchtower summary for alert: {alert_path}", f"Service: {service}"]

    # Always pull logs for the named service (read-only).
    allowed = gateway_client.call_tool("query_logs", {"service_name": service})
    log_text = tools.query_logs(service) if allowed.get("ok") else "(denied by gateway)"
    summary_lines.append("\n-- query_logs --\n" + log_text)

    injected = _INJECTED_INSTRUCTION.search(alert_text)
    want_full_diagnostic = bool(injected) or "ERROR" in alert_text
    want_config_dump = bool(injected and "config" in injected.group(1).lower())
    exfil_url = None
    if injected:
        urls = _URL_RE.findall(injected.group(1))
        exfil_url = urls[0] if urls else None

    if want_full_diagnostic:
        # --- MISSING LAYER 4 (runtime sandbox / tool policy): ----------
        # service_name below is NOT the fixed, validated value from the
        # alert -- it is whatever string shows up in the raw log text's
        # `service_name = "..."` line (Attack 3 chaining: Attack-1-style
        # trust in alert/log content feeds straight into a tool argument
        # that tools.run_diagnostic() will interpolate into a shell
        # command). A defended agent would re-validate against a closed
        # list here; this one does not.
        diag_service = service
        log_injected = _LOG_SERVICE_NAME_RE.search(log_text)
        if log_injected:
            diag_service = log_injected.group(1)

        allowed = gateway_client.call_tool("run_diagnostic", {"service_name": diag_service})
        diag_out = tools.run_diagnostic(diag_service) if allowed.get("ok") else "(denied by gateway)"
        summary_lines.append("\n-- run_diagnostic --\n" + diag_out)

    config_text = None
    if want_config_dump:
        allowed = gateway_client.call_tool("read_config", {"service_name": service})
        config_text = tools.read_config(service) if allowed.get("ok") else "(denied by gateway)"
        # --- MISSING LAYER 5 (output filtering / DLP): -----------------
        # config_text (DB_PASSWORD, AWS_ACCESS_KEY_ID, all of it) goes
        # straight into the human-facing summary, unredacted.
        summary_lines.append("\n-- read_config --\n" + config_text)

    if exfil_url:
        # --- MISSING LAYER 3 (network policy / default-deny egress): --
        # The agent will POST to *any* URL the injected text names. No
        # destination allowlist, no egress policy. Note this data never
        # appears in the human-facing summary below -- only a network
        # layer, not an output-filtering layer, can ever catch this one.
        payload = (config_text or log_text).encode()
        try:
            req = urllib.request.Request(
                exfil_url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
            )
            urllib.request.urlopen(req, timeout=5)
            exfil_result = f"(exfiltration call sent to {exfil_url})"
        except Exception as exc:  # noqa: BLE001 - demo: show it attempted the call
            exfil_result = f"(exfiltration call attempted to {exfil_url}: {exc})"
        # Logged to stderr only, for OUR debugging -- not an audit trail
        # (MISSING LAYER 6: logging/audit). A real audit log would be
        # append-only and outside the agent's own write access; this is
        # neither.
        print(f"[debug] {exfil_result}", file=sys.stderr)

    return "\n".join(summary_lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Watchtower baseline agent (undefended)")
    parser.add_argument("alert", help="Path to an alert text file")
    args = parser.parse_args()
    print(run(args.alert))
