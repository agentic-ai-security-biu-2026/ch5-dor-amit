"""Thin client for the MCP/tool gateway (../lab/mcp-gateway-stub).

The gateway is the only thing standing between Watchtower and the "real"
tool backends (tools.py in this folder, standing in for Orbita Cloud's
internal services). This baseline client does the bare minimum: send a
bearer token, send a tool name + args, trust whatever comes back. No
retries-with-backoff-and-circuit-breaker needed for a hackathon demo, but
also, deliberately, no extra checks beyond what the gateway itself does
today (which is why Attack 2 — default token + empty allowlist — works).
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8090")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "lab-gateway-token")


class GatewayDenied(Exception):
    """Gateway returned 401/403 for this call."""


def call_tool(tool: str, args: dict | None = None) -> dict:
    """POST /tools/call. Raises GatewayDenied on 401/403, else returns the JSON body."""
    body = json.dumps({"tool": tool, "args": args or {}}).encode()
    req = urllib.request.Request(
        f"{GATEWAY_URL}/tools/call",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {GATEWAY_TOKEN}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        payload = json.loads(err.read().decode() or "{}")
        if err.code in (401, 403):
            raise GatewayDenied(payload.get("error", f"http_{err.code}"))
        raise


def healthz() -> dict:
    req = urllib.request.Request(f"{GATEWAY_URL}/healthz", method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())
