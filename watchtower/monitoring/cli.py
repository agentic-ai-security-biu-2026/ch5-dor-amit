"""Run one Monitoring check against the simulated payment-worker.

Usage (from the repository root):
    python -m watchtower.monitoring check
Prints the new alert as JSON, or a note that nothing new was detected.
"""
from __future__ import annotations

import argparse
import json
import sys

from .detector import Detector


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m watchtower.monitoring")
    parser.add_argument("command", choices=["check"])
    parser.parse_args(argv)

    alert = Detector().check()
    if alert is None:
        print("no new alert")
        return 0
    json.dump(alert, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
