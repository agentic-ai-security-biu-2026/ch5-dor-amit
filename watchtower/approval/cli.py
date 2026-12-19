"""On-call CLI: record an approve or deny decision.

  python -m watchtower.approval decide --incident-id INC --evidence-ref REF --reason TEXT (--approve | --deny)

The caller's identity is the token in WATCHTOWER_TOKEN_ONCALL_ENGINEER. The token is read from the
environment and never printed. The CLI only creates a decision. It cannot consume one, and it does not
enable restart_service. Policy does not call the approval service yet.

Environment:
  WATCHTOWER_TOKEN_ONCALL_ENGINEER   required
  APPROVAL_URL                       default http://127.0.0.1:8094
Exit codes: 0 decision recorded (201), 1 refused or failed, 2 usage or missing token.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

from .service import ACTION, SERVICE_NAME

DEFAULT_URL = "http://127.0.0.1:8094"
TOKEN_ENV = "WATCHTOWER_TOKEN_ONCALL_ENGINEER"


def build_body(incident_id: str, evidence_ref: str, reason: str, approve: bool) -> dict:
    return {
        "incident_id": incident_id,
        "service": SERVICE_NAME,
        "action": ACTION,
        "args": {"service": SERVICE_NAME, "reason": reason, "incident_id": incident_id,
                 "evidence_ref": evidence_ref},
        "decision": "approved" if approve else "denied",
    }


def submit(url: str, token: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"{url.rstrip('/')}/approvals",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read() or b"{}")
        except ValueError:
            return err.code, {"ok": False, "error": {"code": "invalid_response"}}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {"ok": False, "error": {"code": "unreachable",
                                          "message": "approval service is unreachable"}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m watchtower.approval decide",
                                     description="Record an on-call approve or deny decision.")
    parser.add_argument("--incident-id", required=True, help="canonical incident id (^[A-Za-z0-9_-]{1,64}$)")
    parser.add_argument("--evidence-ref", required=True, help="reference to the diagnostic evidence (1-300 chars)")
    parser.add_argument("--reason", required=True, help="why the decision was made (1-300 chars)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--approve", action="store_true")
    group.add_argument("--deny", action="store_true")
    parser.add_argument("--url", default=os.environ.get("APPROVAL_URL", DEFAULT_URL))
    args = parser.parse_args(argv)

    token = os.environ.get(TOKEN_ENV, "")
    if not token:
        print(f"decide: {TOKEN_ENV} is not set; refusing to submit", file=sys.stderr)
        return 2
    body = build_body(args.incident_id, args.evidence_ref, args.reason, args.approve)
    status, out = submit(args.url, token, body)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if status == 201 else 1
