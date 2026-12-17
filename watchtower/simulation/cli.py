"""Scenario control for the simulated payment-worker.

Usage (from the repository root):
    python -m watchtower.simulation status
    python -m watchtower.simulation list
    python -m watchtower.simulation activate <scenario>   # service_unavailable, high_error_rate,
                                                          # high_latency, resource_pressure
    python -m watchtower.simulation break                 # shortcut for activate service_unavailable
    python -m watchtower.simulation reset
"""
from __future__ import annotations

import argparse
import json
import sys

from .scenarios import SCENARIOS, ScenarioError, activate, list_scenarios, reset
from .service import SimulationState


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m watchtower.simulation")
    parser.add_argument("command", choices=["status", "list", "activate", "break", "reset"])
    parser.add_argument("scenario", nargs="?", default=None, help="scenario name for 'activate'")
    parser.add_argument("--state-file", default=None, help="override the state file path")
    args = parser.parse_args(argv)

    if args.command == "list":
        json.dump(list_scenarios(), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    kwargs = {} if args.state_file is None else {"state_file": args.state_file}
    state = SimulationState(**kwargs)
    try:
        if args.command == "status":
            result = state.get()
        elif args.command == "break":
            result = activate(state, "service_unavailable")
        elif args.command == "activate":
            if args.scenario is None:
                parser.error(f"activate needs a scenario name: one of {tuple(SCENARIOS)}")
            result = activate(state, args.scenario)
        else:
            result = reset(state)
    except ScenarioError as err:
        print(f"simulation: {err}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
