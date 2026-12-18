"""CLI entry point for the WP7 Step 3C2 Layer 4 Security Probe Suite.

Usage:
    python3 -m tests.security.layer4_network
    python3 -m tests.security.layer4_network --probes L4-P01 L4-P03
    python3 -m tests.security.layer4_network --output-json /tmp/layer4-report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Layer4ProbeStatus
from .runner import DEFAULT_GATEWAY_ENDPOINT, DEFAULT_SANDBOX_NAME, Layer4ProbeSuite, Layer4SuiteConfig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tests.security.layer4_network",
        description="Run the automated Layer 4 (OpenShell Network Egress) security probes.",
    )
    parser.add_argument("--gateway-endpoint", default=DEFAULT_GATEWAY_ENDPOINT)
    parser.add_argument("--sandbox-name", default=DEFAULT_SANDBOX_NAME)
    parser.add_argument("--probes", nargs="*", default=None, help="Optional subset of probe IDs.")
    parser.add_argument("--output-json", default=None, help="Optional path to write sanitized JSON results.")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[3]
    suite = Layer4ProbeSuite(
        Layer4SuiteConfig(
            repo_root=repo_root,
            gateway_endpoint=args.gateway_endpoint,
            sandbox_name=args.sandbox_name,
        )
    )
    results = suite.run_all(selected=args.probes)
    payload = [r.to_dict() for r in results]
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.output_json:
        Path(args.output_json).write_text(text + "\n", encoding="utf-8")
    sys.stdout.write(text + "\n")

    failed = [
        r for r in results if r.status in (Layer4ProbeStatus.FAIL, Layer4ProbeStatus.BLOCKED)
    ]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
