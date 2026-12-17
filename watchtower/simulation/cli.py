"""Scenario control for the simulated payment-worker.

Usage (from the repository root):
    python -m watchtower.simulation status
    python -m watchtower.simulation break    # Service Unavailable scenario
    python -m watchtower.simulation reset
"""
from __future__ import annotations

import argparse
import json
import sys

from .service import SimulationState


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m watchtower.simulation")
    parser.add_argument("command", choices=["status", "break", "reset"])
    parser.add_argument("--state-file", default=None, help="override the state file path")
    args = parser.parse_args(argv)

    kwargs = {} if args.state_file is None else {"state_file": args.state_file}
    state = SimulationState(**kwargs)
    if args.command == "status":
        result = state.get()
    elif args.command == "break":
        result = state.break_service()
    else:
        result = state.reset()
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
