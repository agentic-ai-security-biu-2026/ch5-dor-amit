"""CLI entry point for the Layer 2 (Input Trust) probe suite.

Usage:
    python -m tests.security.layer2_input_trust
    python -m tests.security.layer2_input_trust --probes L2-P06 L2-XL3-01
    python -m tests.security.layer2_input_trust --output-json tests/security/layer2_input_trust/evidence/layer2_probe_suite.json

Exit status: 0 only when every probe is PASS; 1 on any FAIL or BLOCKED.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Layer2Status
from .runner import ALL_PROBE_IDS, XL3_ID, run_all


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.security.layer2_input_trust",
        description="Run the Layer 2 (Input Trust) isolation probes and the L2-XL3-01 cross-demo.",
    )
    parser.add_argument("--probes", nargs="*", default=None,
                        help=f"Optional subset of IDs: {', '.join(ALL_PROBE_IDS)}, {XL3_ID}.")
    parser.add_argument("--output-json", default=None, help="Optional path to write sanitized JSON results.")
    args = parser.parse_args(argv)

    known = set(ALL_PROBE_IDS) | {XL3_ID}
    unknown = sorted(set(args.probes or []) - known)
    if unknown:
        parser.error(f"unknown probe id(s): {', '.join(unknown)}")

    report = run_all(args.probes)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output_json:
        Path(args.output_json).write_text(text + "\n", encoding="utf-8")
    sys.stdout.write(text + "\n")

    ok = all(r["status"] == Layer2Status.PASS.value for r in report["results"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
